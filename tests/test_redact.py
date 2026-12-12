"""#run7 SEC-B2C: the single-source secret redaction shared by the driver
(tool output) and synthesize (shareable report bodies)."""
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

from tests._test_helpers import REPO_ROOT
import scripts.discovery as discovery
from tests._test_helpers import (fake_aws_key, fake_jwt, fake_pem,
                           pem_begin, pem_end)
import scripts.redact as redact


class TestRedact(unittest.TestCase):
    def test_masks_each_secret_format(self):
        cases = {
            "ghp_" + "A" * 36: "[REDACTED_TOKEN]",
            "github_pat_" + "b" * 40: "[REDACTED_TOKEN]",
            "sk-" + "c" * 32: "[REDACTED_KEY]",
            "AKIA" + "1234567890ABCDEF": "[REDACTED_AWS_KEY]",
            "xoxb-" + "1234567890-abcdefghij": "[REDACTED_SLACK_TOKEN]",
            "AIza" + "D" * 35: "[REDACTED_GOOGLE_KEY]",
            "GEMINI_API_KEY=" + "custom_val_" + "123": "GEMINI_API_KEY=[REDACTED_GOOGLE_KEY]",
            'GEMINI_API_KEY="' + "abc 123" + '"': 'GEMINI_API_KEY="[REDACTED_GOOGLE_KEY]"',
            "--env GEMINI_API_KEY='" + "xyz" + "'": "--env GEMINI_API_KEY='[REDACTED_GOOGLE_KEY]'",
            "GEMINI_API_KEY: " + "abc": "GEMINI_API_KEY: [REDACTED_GOOGLE_KEY]",
            '"GEMINI_API_KEY": "' + "json_val_987" + '"': '"GEMINI_API_KEY": "[REDACTED_GOOGLE_KEY]"',
        }
        for secret, marker in cases.items():
            out = redact.redact("leak: %s here" % secret)
            self.assertIn(marker, out, secret)
            self.assertNotIn(secret, out, secret)
        self.assertNotIn("abc 123", redact.redact('GEMINI_API_KEY="' + "abc 123" + '"'))
        self.assertNotIn("123", redact.redact('GEMINI_API_KEY="' + "abc 123" + '"'))
        self.assertNotIn("xyz", redact.redact("--env GEMINI_API_KEY='" + "xyz" + "'"))
        self.assertNotIn("abc", redact.redact("GEMINI_API_KEY: " + "abc"))
        self.assertNotIn("json_val_987", redact.redact('{"GEMINI_API_KEY": "' + "json_val_987" + '"}'))

    def test_masks_bearer_keeping_prefix(self):
        out = redact.redact("Authorization: Bearer " + "z" * 24)
        self.assertIn("Bearer [REDACTED]", out)
        self.assertNotIn("z" * 24, out)

    def test_masks_bearer_in_any_letter_case(self):
        """#3758 row 6. HTTP reads the scheme name without regard to case, and a log or a
        curl line writes `bearer` and `BEARER` as readily as `Bearer`. The rule's `(?i)` is
        what covers them; without it only the capitalised word was masked, and no test
        used another spelling."""
        for token in ("z" * 24, "abc.def-ghi_jkl.mnop0123", "a1B2c3D4e5F6g7H8i9J0"):
            for word in ("bearer", "BEARER", "Bearer", "bEaReR"):
                with self.subTest(word=word, token=token):
                    self.assertEqual("authorization: %s [REDACTED]" % word,
                                     redact.redact("authorization: %s %s" % (word, token)))
                    out = redact.redact("curl -H 'x: y' sent %s %s to the host" % (word, token))
                    self.assertEqual("curl -H 'x: y' sent %s [REDACTED] to the host" % word, out)

    # #3291: the sk- pattern is left-anchored. Every hit of the unanchored one
    # in the #3173 audit was a word ending in `sk` -- a semgrep rule id -- and
    # none was a key.
    SK_BODY = "Qw3rTy7uI9oP1aS5dF"            # 18 id chars: over the 16 floor

    def test_an_sk_inside_a_word_is_left_alone(self):
        for text in ("python.flask-" + self.SK_BODY,
                     "rules.high-risk-" + self.SK_BODY,
                     "generic.unmask-" + self.SK_BODY,
                     "x_sk-" + self.SK_BODY,       # the lookbehind's `_` edge
                     "9sk-" + self.SK_BODY,        # ...its digit edge
                     "a-sk-" + self.SK_BODY):      # ...and its `-` edge
            with self.subTest(text=text):
                self.assertEqual(redact.redact("rule %s fired" % text),
                                 "rule %s fired" % text)

    def test_an_sk_key_after_a_boundary_is_still_redacted(self):
        for key in ("sk-" + self.SK_BODY,
                    "sk-proj-" + self.SK_BODY,
                    "sk-ant-api03-" + self.SK_BODY):
            for shape in ("%s", "leak %s", "OPENAI_API_KEY=%s", "key: %s",
                          '"%s"', "'%s'", "Authorization: Bearer %s",
                          "(%s)", "[%s]", "a,%s", "https://api.example/v1/%s",
                          "https://api.example/v1?key=%s"):
                text = shape % key
                with self.subTest(text=text):
                    out = redact.redact(text)
                    self.assertNotIn(self.SK_BODY, out)
                    self.assertTrue("[REDACTED_KEY]" in out or "[REDACTED]" in out, out)

    def test_masks_pem_private_key_block(self):
        pem = fake_pem("MIIEpAIBAAKCAQEA...secret...")
        out = redact.redact("here it is:\n%s\nend" % pem)
        self.assertIn("[REDACTED_PRIVATE_KEY]", out)
        self.assertNotIn("secret", out)

    def test_an_unterminated_pem_does_not_swallow_what_follows_it(self):
        """#1639 P11 F1: the PEM rule is the ONE pattern here that is not
        anchored to a character class -- it used to be `.*?` under DOTALL, so a
        BEGIN with no END of its own ran on until it found somebody else's END
        and deleted everything in between. A truncated key snippet (the gitleaks
        golden quoted one before #2313 re-captured it; the shape is pinned
        synthetically here) plus any later complete block is all it takes."""
        text = (pem_begin() + "\nMIIBtruncated\n"
                "KEEP THIS LINE\n"
                + fake_pem("MIIBrealkey") + "\n")
        out = redact.redact(text)
        self.assertIn("KEEP THIS LINE", out)
        self.assertIn("[REDACTED_PRIVATE_KEY]", out)
        self.assertNotIn("MIIBrealkey", out)

    # A PEM as it is embedded in C/C++/Java/older-Python source: one
    # double-quoted literal per line, concatenated. Quotes sit INSIDE the block,
    # which is why a `[^"]`-bounded body could not match it.
    QUOTED_SOURCE_PEM = (
        'KEY = ("%s\\n"\n'
        '       "MIIEpAIBAAKCAQEAxLEAKEDKEYBODY0123456789abcdef\\n"\n'
        '       "%s")' % (pem_begin(), pem_end()))

    def test_masks_a_pem_quoted_from_source_as_adjacent_string_literals(self):
        """#1639 P11 round 2 N1: the round-1 `[^"]` bound silently stopped
        masking this shape -- a real private key published into report.json and
        written unmasked into `.panopticon/tools/`. The body is bounded by
        LENGTH now, not by a character class, so the quotes are irrelevant."""
        out = redact.redact("app/crypto.py embeds it:\n" + self.QUOTED_SOURCE_PEM)
        self.assertIn("[REDACTED_PRIVATE_KEY]", out)
        self.assertNotIn("MIIEpAIBAAKCAQEAxLEAKEDKEYBODY", out)

    def test_masks_that_same_shape_in_a_report_leaf(self):
        """The report path is per-leaf (`redact_tree`), which is where the
        reviewer found it published: the finding text is one string, so the
        leaf walk offers no protection the pattern does not provide itself."""
        out = redact.redact_tree({"findings": [
            {"id": "SEC-1", "location": {"file": "app/crypto.py", "line_start": 4},
             "description": "committed key:\n" + self.QUOTED_SOURCE_PEM}]})
        f = out["findings"][0]
        self.assertIn("[REDACTED_PRIVATE_KEY]", f["description"])
        self.assertNotIn("MIIEpAIBAAKCAQEAxLEAKEDKEYBODY", f["description"])
        # Structure and non-secret leaves untouched.
        self.assertEqual(f["location"], {"file": "app/crypto.py", "line_start": 4})
        self.assertEqual(f["id"], "SEC-1")

    def test_a_pem_body_over_the_rule_bound_is_still_masked(self):
        """The rule's 16 KiB bound keeps a flat pass from swallowing fields
        between two blocks; it used to mean a body LONGER than that was not
        masked at all, header included (#2987). `_mask_overlong_keys` closes
        that: the same block, unbounded, still one block at a time."""
        far = fake_pem("A" * 20000)
        self.assertIsNone(
            [pat for pat, _r in redact._PATTERNS if "PRIVATE KEY" in pat.pattern][0]
            .search(far), "the bounded rule itself must still decline this body")
        self.assertEqual("before [REDACTED_PRIVATE_KEY] after",
                         redact.redact("before " + far + " after"))

    def test_an_unterminated_pem_over_the_bound_is_not_a_runaway(self):
        """The same bound from the other side: a BEGIN with no END anywhere
        leaves the document exactly as it was (nothing masked), rather than the
        engine scanning to EOF for a close that never comes."""
        text = (pem_begin() + "\n" + "B" * 20000 +
                "\nTRAILING EVIDENCE\n")
        self.assertEqual(redact.redact(text), text)

    def test_preserves_prose_that_only_mentions_a_format(self):
        # anchored to prefix+length -> a bare mention is NOT a well-formed token
        for prose in ("store the ghp_ token in the env",
                      "an sk- key is required", "the AKIA prefix identifies AWS",
                      "use a Bearer token"):
            self.assertEqual(redact.redact(prose), prose, prose)

    def test_empty_and_non_string(self):
        self.assertEqual(redact.redact(""), "")
        self.assertEqual(redact.redact(None), "")
        self.assertEqual(redact.redact(123), "123")

    def test_redact_tree_deep_walks_without_mutating_input(self):
        secret = "ghp_" + "Q" * 36
        src = {"findings": [{"id": "F1", "severity": "HIGH", "line": 5,
                             "description": "token %s leaked" % secret,
                             "references": ["see %s" % secret],
                             "location": {"file": "src/a.py"}}]}
        out = redact.redact_tree(src)
        # input untouched
        self.assertIn(secret, src["findings"][0]["description"])
        # copy fully masked, structure + non-string scalars preserved
        f = out["findings"][0]
        self.assertNotIn(secret, f["description"])
        self.assertIn("[REDACTED_TOKEN]", f["description"])
        self.assertNotIn(secret, f["references"][0])
        self.assertEqual(f["id"], "F1")
        self.assertEqual(f["severity"], "HIGH")
        self.assertEqual(f["line"], 5)                 # int passes through
        self.assertEqual(f["location"]["file"], "src/a.py")

    def test_redact_tree_masks_a_token_shaped_key_and_keeps_its_value_apart(self):
        # #3235: keys were copied unchanged, so a secret parked as a mapping key survived.
        token, other = "ghp_" + "K" * 36, "ghp_" + "Q" * 36
        out = redact.redact_tree({token: 1, other: 2, "plain": {"tool": "semgrep"}, 7: "x"})
        self.assertNotIn(token, json.dumps(out))
        self.assertNotIn(other, json.dumps(out))
        self.assertEqual(sorted([1, 2]), sorted(v for k, v in out.items() if "REDACTED" in str(k)))
        self.assertEqual({"tool": "semgrep"}, out["plain"])
        self.assertEqual("x", out[7])

    def test_redact_tree_leaves_ordinary_keys_and_order_alone(self):
        src = {"b": 1, "a": {"semgrep": 2}, "tools_suppressed": {"vendor": 3},
               "/src/build/3fa85f64-5717-4562-b3fc-2c963f66afa6/app.py": {"loc": 3}}
        out = redact.redact_tree(src)
        self.assertEqual(src, out)
        self.assertEqual(list(src), list(out))

    def test_redact_tree_scalar_passthrough(self):
        self.assertEqual(redact.redact_tree(42), 42)
        self.assertEqual(redact.redact_tree(None), None)
        self.assertEqual(redact.redact_tree(True), True)


class TestAKeyLongerThanTheRuleBound(unittest.TestCase):
    """#2987: an overlong private-key block that HAS its END. The bounded rule
    declines it, and `_mask_overlong_keys` must finish the job without ever
    spanning two blocks."""

    LINES = "\n".join("A" * 64 for _ in range(400))      # ~26 KiB of 64-char lines

    def _assert_no_key_line(self, out):
        self.assertNotIn("A" * 64, out)
        self.assertIn("[REDACTED_PRIVATE_KEY]", out)

    def test_both_body_shapes_are_masked_whole(self):
        for body in (self.LINES, "A" * 20000):
            with self.subTest(lines="\n" in body):
                out = redact.redact("x " + fake_pem(body) + " y")
                self.assertEqual("x [REDACTED_PRIVATE_KEY] y", out)

    def test_every_label_the_rule_takes(self):
        # the rule's labels are `[A-Z ]*` on each side and need not agree, so
        # the post-pass must take the same blocks -- an RSA BEGIN closed by an
        # EC END included
        for begin, end in (("RSA ", "RSA "), ("EC ", "EC "), ("OPENSSH ", "OPENSSH "),
                           ("ENCRYPTED ", "ENCRYPTED "), ("", ""), ("RSA ", "EC ")):
            with self.subTest(begin=begin, end=end):
                block = "%s\n%s\n%s" % (pem_begin(begin), self.LINES, pem_end(end))
                self.assertEqual("[REDACTED_PRIVATE_KEY]", redact.redact(block))

    def test_a_header_the_rule_does_not_take_is_not_one_to_the_post_pass(self):
        # one source for both readers: a PUBLIC KEY header opens no block for
        # the rule, so it opens none for the post-pass either, whatever END
        # comes after it
        for size in (100, len(self.LINES)):
            with self.subTest(overlong=size > 16384):
                text = "-----BEGIN PUBLIC KEY-----\n%s\n%s" % (self.LINES[:size], pem_end())
                self.assertEqual(text, redact.redact(text))

    def test_a_label_word_inside_the_body_does_not_end_the_block(self):
        # the END is the rule's own `-----END[A-Z ]*PRIVATE KEY-----`, not a
        # bare `PRIVATE KEY-----`: a body that happens to carry that tail must
        # not close the block early and publish the rest of the key
        body = self.LINES[:8000] + "\nxPRIVATE KEY-----\n" + self.LINES[8000:]
        self.assertEqual("[REDACTED_PRIVATE_KEY]", redact.redact(fake_pem(body)))

    def test_text_between_two_blocks_survives(self):
        out = redact.redact("a " + fake_pem(self.LINES) + " MID " + fake_pem("MIIBshort")
                            + " " + fake_pem(self.LINES) + " z")
        self.assertEqual("a [REDACTED_PRIVATE_KEY] MID [REDACTED_PRIVATE_KEY] "
                         "[REDACTED_PRIVATE_KEY] z", out)

    def test_an_unterminated_header_never_borrows_a_later_blocks_end(self):
        # the #1639 guarantee, kept: a truncated header (a scanner snippet)
        # followed by a complete overlong block. Only the block is masked;
        # the snippet and everything between stay exactly as they were.
        snippet = pem_begin() + "\nMIIBtruncated\n<Record id=2/>\n"
        out = redact.redact(snippet + fake_pem(self.LINES))
        self.assertEqual(snippet + "[REDACTED_PRIVATE_KEY]", out)

    def test_the_stored_reply_keeps_no_key_line(self):
        # the issue's own surface: `persist` stores `_safe_reply`'s `kept`
        kept, _truncated = redact._safe_reply(
            '{"findings": [], "note": "%s"}' % fake_pem(self.LINES).replace("\n", "\\n"))
        self._assert_no_key_line(kept)
        kept, _truncated = redact._safe_reply("prose\n" + fake_pem(self.LINES) + "\ntail")
        self._assert_no_key_line(kept)
        self.assertTrue(kept.endswith("\ntail"), kept[-40:])

    def test_the_stored_reply_keeps_nothing_from_a_key_header_with_no_end(self):
        """#3758 row 3. The redactor masks a private key as a block, BEGIN to END. A header
        whose END is missing, or lies past the scan horizon, is no block: the redactor leaves
        it and every key line under it. `_safe_reply` drops everything from such a header
        on, and that cut is the only thing between those lines and the rejected-reply
        record. With the cut removed, every test passed."""
        body = self.LINES
        text = "prose before\n" + pem_begin() + "\n" + body + "\n"
        # The redactor alone keeps the header and the key lines under it.
        self.assertIn(body.splitlines()[0], redact.redact_tree(text))
        kept, truncated = redact._safe_reply(text)
        self.assertEqual("prose before\n", kept)
        self.assertTrue(truncated)
        self.assertNotIn("A" * 64, kept)

    def test_a_key_whose_end_lies_past_the_scan_horizon_is_dropped_from_its_header(self):
        """The same cut, reached the way the docstring names: the END is in the reply, and
        beyond what the redactor is handed."""
        block = fake_pem(self.LINES)
        with mock.patch.object(redact, "REDACT_CAP", 400), \
                mock.patch.object(redact, "REJECTED_CAP", 300):
            text = "prose before\n" + block + "\nprose after\n"
            self.assertGreater(text.index(pem_end()), 400)        # the END is past the horizon
            kept, truncated = redact._safe_reply(text)
        self.assertEqual("prose before\n", kept)
        self.assertTrue(truncated)
        self.assertNotIn("A" * 64, kept)
        # A header that HAS its END in range is a block, masked whole, and the rest is kept.
        whole, _truncated = redact._safe_reply("prose before\n" + block + "\nprose after\n")
        self.assertEqual("prose before\n[REDACTED_PRIVATE_KEY]\nprose after\n", whole)

    def test_a_report_leaf_keeps_no_key_line(self):
        tree = redact.redact_tree({"findings": [{"id": "SEC-1",
                                                 "snippet": fake_pem(self.LINES)}]})
        self.assertEqual("[REDACTED_PRIVATE_KEY]", tree["findings"][0]["snippet"])
        self.assertEqual("SEC-1", tree["findings"][0]["id"])

    def test_the_post_pass_is_linear_in_the_surviving_headers(self):
        # 20k unterminated headers ahead of ONE overlong block at the end.
        # Searching for an END from each header rescans to the end of the
        # string every time -- O(n*h), seconds at this size; the two forward
        # cursors make it one pass. The bound separates the two by well over
        # an order of magnitude on any machine this suite runs on.
        # The second case has no END anywhere, the other way to rescan.
        import time
        headers = (pem_begin() + "\n" + "B" * 60 + "\n") * 20000
        for tail, expected in ((fake_pem(self.LINES), "[REDACTED_PRIVATE_KEY]"),
                               (pem_end()[:-1], pem_end()[:-1])):
            with self.subTest(closed=tail != expected):
                text = headers + tail
                started = time.perf_counter()
                out = redact._mask_overlong_keys(text)
                elapsed = time.perf_counter() - started
                self.assertEqual(headers + expected, out)
                self.assertLess(elapsed, 0.5, "%.2fs for %d bytes" % (elapsed, len(text)))


class TestRedactBareUuidSecret(unittest.TestCase):
    """#run12 SEC: every pattern above needs a token prefix (ghp_, sk-, AKIA) or
    an assignment (Bearer). A secret *scanner* emits the secret with that context
    stripped -- gitleaks reported a leaked API key as the bare snippet
    `<uuid>` -- so nothing matched and the live key rode
    into the shareable report. Shape, not context, is the only thing left to
    match on. Synthetic UUID below; the real one is rotated and dead.
    """

    UUID = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"

    def test_masks_a_bare_uuid_shaped_secret(self):
        out = redact.redact("generic-api-key detected: %s" % self.UUID)
        self.assertIn("[REDACTED_UUID]", out)
        self.assertNotIn(self.UUID, out)

    def test_masks_uppercase_uuid(self):
        out = redact.redact("key %s here" % self.UUID.upper())
        self.assertIn("[REDACTED_UUID]", out)
        self.assertNotIn(self.UUID.upper(), out)

    def test_masks_uuid_inside_a_finding_tree(self):
        src = {"description": "the value %s appears in .env" % self.UUID}
        out = redact.redact_tree(src)
        self.assertNotIn(self.UUID, out["description"])
        self.assertIn("[REDACTED_UUID]", out["description"])

    def test_does_not_mask_panopticon_identifiers(self):
        """The rule is deliberately the hyphenated 8-4-4-4-12 form only. These
        real identifier shapes must survive, or every report gets mangled."""
        for benign in ("claude-redteam-repo-20260909-6cc4359b",   # run tag
                       "a1b2c3d4e5f60718",                        # fingerprint
                       "0b8ee306",                                # short hex
                       "d41d8cd98f00b204e9800998ecf8427e",        # md5, 32 hex
                       "2026-09-09", "v5.1.0-rc1"):
            self.assertEqual(redact.redact("id %s ok" % benign),
                             "id %s ok" % benign, benign)


class TestRedactAdditionalVendorFormats(unittest.TestCase):
    """Each format below was FP-measured before being added: zero matches across
    run-12 finding text, all tracked source, and the goldens -- while firing on a
    well-formed specimen. All are anchored to a vendor prefix, or (JWT) to a
    three-segment base64url structure, which is what buys that zero. Contrast
    TestRedactRejectsGenericDetection."""

    CASES = {
        fake_jwt(): "[REDACTED_JWT]",
        "glpat-" + "A" * 20: "[REDACTED_TOKEN]",
        "npm_" + "b" * 36: "[REDACTED_TOKEN]",
        "hf_" + "c" * 34: "[REDACTED_TOKEN]",
        "SG." + "d" * 22 + "." + "e" * 43: "[REDACTED_KEY]",
        "dop_v1_" + "0" * 64: "[REDACTED_KEY]",
        "sk_live_" + "f" * 24: "[REDACTED_KEY]",
        "pypi-" + "g" * 40: "[REDACTED_TOKEN]",
        "xapp-1-" + "H" * 20: "[REDACTED_SLACK_TOKEN]",
        "https://hooks.slack.com/services/" + "T" * 9 + "/" + "B" * 9 + "/" + "Z" * 24:
            "[REDACTED_SLACK_WEBHOOK]",
    }

    def test_masks_each_added_format(self):
        for secret, marker in self.CASES.items():
            out = redact.redact("leak: %s here" % secret)
            self.assertIn(marker, out, secret)
            self.assertNotIn(secret, out, secret)

    def test_format_names_and_incomplete_credentials_stay_readable(self):
        for text in ("JWT eyJheader.eyJpayload.signature", "glpat-example",
                     "npm_example", "pypi-example", "https://hooks.slack.com/services/",
                     "https://hooks.slack.com/services/Tshort/Bshort/example"):
            with self.subTest(text=text):
                self.assertEqual(redact.redact(text), text)

    def test_added_formats_survive_the_tree_walk(self):
        jwt = [k for k in self.CASES if k.startswith("eyJ")][0]
        out = redact.redact_tree({"d": "header %s trailer" % jwt})
        self.assertNotIn(jwt, out["d"])


class TestRedactUrlCredentials(unittest.TestCase):
    """#1572 (AGT-D1B): the finding's own example -- a connection string with a
    password in it -- is a STRUCTURAL shape, not an entropy guess.

    `redact_report_secrets` is the last stop before report.json, its HTML and
    the X0X candidate artifact, all of which the project treats as shareable,
    and its whole reason for existing is the case where a reviewing agent quoted
    a credential verbatim to substantiate a finding. A JDBC/Postgres/AMQP URL
    with userinfo in it was not one of the sixteen shapes it knew.

    The password ALONE is masked. `postgres://svc_reports:...@db.internal:5432`
    with the user and host intact still tells a reader which credential leaked
    and where it points -- which is the difference between a finding they can
    act on and one they have to re-derive. It is also what keeps the shape
    distinguishable from the sibling mask `scripts.tools.pip_audit` applies at
    the PRODUCER, which takes the whole userinfo because a dropped
    `--index-url` line has no diagnostic value to preserve.

    This epic's rule, in full: add shapes, measure each before adding, never add
    a generic detector. The measurement is
    `TestUrlCredentialShapeIsFpMeasured`, and `TestRedactRejectsGenericDetection`
    below is the half that stays shut.
    """

    CASES = (
        ("postgres://svc_reports:s3cr3t@db.internal:5432/app",
         "postgres://svc_reports:[REDACTED]@db.internal:5432/app"),
        ("jdbc:mysql://root:hunter2@10.0.0.4/orders",
         "jdbc:mysql://root:[REDACTED]@10.0.0.4/orders"),
        ("amqps://bus:Tr0ub4dor@rabbit.prod.svc:5671/%2f",
         "amqps://bus:[REDACTED]@rabbit.prod.svc:5671/%2f"),
        ("https://ci-bot:ghp_notarealtoken@github.example.com/org/repo.git",
         "https://ci-bot:[REDACTED]@github.example.com/org/repo.git"),
        ("mongodb+srv://admin:p%40ss@cluster0.example.net/db",
         "mongodb+srv://admin:[REDACTED]@cluster0.example.net/db"),
    )

    def test_the_password_is_masked_and_the_locus_survives(self):
        for raw, expected in self.CASES:
            self.assertEqual(redact.redact("dsn=%s end" % raw),
                             "dsn=%s end" % expected, raw)

    def test_it_survives_the_tree_walk(self):
        out = redact.redact_tree(
            {"evidence": {"snippet": "DSN = 'postgres://u:pw@h/db'"}})
        self.assertNotIn("pw@", out["evidence"]["snippet"])
        self.assertIn("postgres://u:[REDACTED]@h/db", out["evidence"]["snippet"])

    def test_urls_without_a_password_are_untouched(self):
        for url in ("https://github.com/panopticon-scanner/panopticon/pull/1566",
                    "http://localhost:8080/health",
                    "ssh://git@github.com/org/repo.git",      # user, no password
                    "https://user@example.com/path",
                    "https://example.com:8443/a@b",           # '@' after the path
                    "git@github.com:org/repo.git"):           # scp form, no scheme
            self.assertEqual(redact.redact("ref %s ok" % url),
                             "ref %s ok" % url, url)

    def test_it_cannot_run_out_of_one_json_field_into_the_next(self):
        # The flat pass over a non-JSON capture has no parse to protect it, so
        # every rule but the PEM body is anchored to classes excluding quotes.
        probe = '{"a": "postgres://u:", "b": "pw@host/db"}'
        self.assertEqual(redact.redact(probe), probe)

    # Item 24 R1-5. Two shapes the first cut of this rule let through, both of
    # them the NORMAL form for what they carry rather than an edge case.
    EMPTY_USER = (
        # redis and AMQP put the password in a userinfo with NO user at all --
        # that is the documented form, not a malformed one. `[^\s/:@"\']+` on
        # the user required at least one character, so the whole shape missed.
        ("redis://:s3cr3tpw@cache.internal:6379/0",
         "redis://:[REDACTED]@cache.internal:6379/0"),
        ("amqp://:guest@rabbit:5672/%2f",
         "amqp://:[REDACTED]@rabbit:5672/%2f"),
    )

    def test_an_empty_user_still_masks_the_password(self):
        for raw, expected in self.EMPTY_USER:
            self.assertEqual(redact.redact("url=%s end" % raw),
                             "url=%s end" % expected, raw)

    def test_a_json_escaped_url_is_masked_too(self):
        # This pass runs FLAT over raw captures, and a SARIF/JSON capture
        # escapes every forward slash it was given that way: the literal text
        # the redactor sees is `postgres:\/\/u:pw@h`. The credential is no less
        # live for having been escaped on the way in.
        raw = r'{"message": "connect postgres:\/\/svc:s3cr3t@db.internal\/app"}'
        out = redact.redact(raw)
        self.assertNotIn("s3cr3t", out)
        self.assertIn(r"postgres:\/\/svc:[REDACTED]@db.internal", out)

    def test_the_escaped_form_still_cannot_cross_a_quote(self):
        probe = r'{"a": "postgres:\/\/u:", "b": "pw@host\/db"}'
        self.assertEqual(redact.redact(probe), probe)


class TestUrlCredentialShapeIsFpMeasured(unittest.TestCase):
    """The measurement #1572's rule was admitted on, pinned so it stays true.

    The rule is run over every text file in the repo's own listing -- the same
    `discovery.discover_repo_files` the review and `driver readiness` use -- and
    every match must be a known credential-URL specimen. The oldest two are: an
    advisory in a captured pip-audit golden quoting
    `https://username:password@proxy:8080` as the shape it is about, and the test
    that pins pip-audit's own producer-side userinfo mask. Neither is an
    identifier anything depends on, and both are precisely what the rule is for.

    RE-MEASURED whenever a specimen moves or is added, with this class's own
    `_matches` over `discover_repo_files`. Item 24 R1-5 widened the rule (empty
    user, JSON-escaped separator) and added no new match anywhere in the tree.
    At #1762 part 2: 552 text files read out of a 556-file listing, 10 matches
    over 6 files, 9 distinct values -- exactly the pairs below (the two
    `https://username:password@` sites share one value, which is why the pair
    count is one higher than the distinct count).

    FALSE POSITIVES: zero. That is the number this class exists to hold at zero
    -- a new match on a git SHA, a path, a fingerprint or a URL without
    credentials fails here, in the PR that introduces it, rather than mangling a
    report months later. A redactor is silent when it is wrong, which is why the
    bar for adding a shape is a measurement rather than a plausible regex.
    """

    EXPECTED = {
        ("tests/goldens/tool-raw/pip-audit.raw", "https://username:password@"),
        ("tests/tools/test_pip_audit.py", "https://bob:hunter2@"),
        # The same golden specimen, quoted by the guard that pins what this rule
        # does to it (`TestRawCaptureRedaction.EXPECTED_MASKS`) -- both sides of
        # the substitution, because the masked form is still a well-formed
        # credential URL and the rule is idempotent on it.
        ("tests/test_tool_capture.py", "https://username:password@"),
        ("tests/test_tool_capture.py", "https://username:[REDACTED]@"),
        # item 25d (#1623): the specimen that holds the loop's terminal
        # messages to this rule. The `paused` message quotes what the HOST
        # said, and the message whose whole purpose is to surface an auth
        # failure is the likeliest of all of them to be carrying a credential.
        ("tests/test_orchestrate_outage.py", "postgres://svc:hunter2@"),
        # #1709: ledger error/refusal specimens, before and after masking.
        ("tests/test_ledger.py", "postgres://worker:%s@"),
        ("tests/test_ledger.py", "postgres://worker:[REDACTED]@"),
        # Pin-updater transport and traceback regressions use fake URL
        # credentials to prove rejection and non-disclosure before target I/O.
        ("tests/test_bump_pins.py", "file://operator:do-not-print@"),
        ("tests/test_bump_pins.py", "https://operator:do-not-print@"),
        ("tests/test_bump_pins.py", "https://operator:%s@"),
    }

    # The rule's own definition and its own specimens. They are full of
    # well-formed credential URLs by construction -- that is what they are for --
    # and they say nothing about whether the rule is noisy on the REST of the
    # tree, which is the question this measurement asks. Named, never globbed:
    # a third file quietly joining this list would be the measurement decaying.
    SELF = ("skill/scripts/redact.py", "tests/test_redact.py")

    PROBE = "postgres://u:pw@h/db"

    @classmethod
    def _rule(cls):
        # Selected by BEHAVIOUR, not by a substring of the pattern source: the
        # separator stopped being the literal `://` when R1-5 taught it the
        # JSON-escaped form, and a selector that reads the regex text goes
        # quietly empty when the regex is edited -- which would leave the whole
        # measurement below passing over an empty match set.
        rules = [pat for pat, _repl in redact._PATTERNS if pat.search(cls.PROBE)]
        assert len(rules) == 1, "expected one URL-credential rule: %s" % rules
        return rules[0]

    def _matches(self):
        listing = discovery.discover_repo_files(REPO_ROOT)
        self.assertGreater(len(listing), 200, "the repo listing collapsed")
        rule, found = self._rule(), set()
        for rel in listing:
            if rel in self.SELF:
                continue
            try:
                with open(os.path.join(REPO_ROOT, rel), "rb") as fh:
                    raw = fh.read()
            except OSError:
                continue
            if b"\0" in raw[:8000]:
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            for m in rule.finditer(text):
                found.add((rel, m.group(0)))
        return found

    def test_every_match_in_the_tree_is_a_credential_url(self):
        self.assertEqual(self._matches(), self.EXPECTED)

    def test_the_rule_fires_on_a_well_formed_specimen(self):
        # Non-vacuity: a rule that matched nothing at all would also pass the
        # assertion above. The two R1-5 shapes are here too, because the FP set
        # is only meaningful for a rule that still catches what it is for.
        for specimen in (self.PROBE, "redis://:pw@cache:6379/0",
                         r"postgres:\/\/u:pw@h"):
            self.assertRegex(specimen, self._rule())


class TestRedactRejectsGenericDetection(unittest.TestCase):
    """Why redact.py has no entropy / long-hex / long-base64 rule, pinned so it
    is not 'improved' back in.

    Measured across run-12 finding text, tracked source, and the goldens:
      hex>=32       ->  13 distinct in source,  26 in goldens (git SHAs, hashes)
      base64>=32    ->  75 distinct in source, 111 in goldens (mostly paths)
      entropy>=4.0  -> 402 distinct in source, 499 in goldens (URLs, paths)

    This project's text is saturated with exactly the shapes a generic detector
    keys on, and masking them breaks reconcile, integrity checking, and the
    readability of every report. A noisy detector is unusable as a REDACTOR --
    it mangles silently. The identifiers below must survive untouched."""

    MUST_SURVIVE = (
        "3d3c42e5aac5ba805825da76410c181273ba90b1",   # git SHA-1, 40 hex
        "6cc4359bc7b24170b30d62615bdca076",           # content hash, 32 hex
        "d41d8cd98f00b204e9800998ecf8427e",           # md5
        "claude-redteam-repo-20260909-6cc4359b",      # run tag
        "/mnt/panopticon/skill/scripts/synth/render.py",
        "https://github.com/panopticon-scanner/panopticon/pull/1566",
        "a1b2c3d4e5f60718",                           # finding fingerprint
    )

    def test_project_identifiers_are_never_masked(self):
        for ident in self.MUST_SURVIVE:
            self.assertEqual(redact.redact("ref %s ok" % ident),
                             "ref %s ok" % ident, ident)


class TestUuidIdentityKeysAreNotSecrets(unittest.TestCase):
    """The UUID rule shipped in #1566 masked SARIF identity fields, because the
    measurement that justified it used `git grep -E '\\b...'` -- and git grep's
    POSIX ERE does NOT honour \\b, so it reported 0 matches where plain grep
    finds 11. Never trust a zero from `git grep -E` with \\b.

    What the goldens actually contain is a clean natural experiment:
        gosec            "guid":   24 UUIDs -- SARIF rule identity, benign
        dependency-check "source": 12 UUIDs -- CVE data source, benign
        gitleaks         "text":    2 UUIDs -- the real leaked secret
    A legitimate UUID is introduced by a key that names it as an identifier; a
    leaked secret is not. That asymmetry is the discriminator."""

    UUID = "f2856fc0-85b7-373f-83e7-6f8582243547"

    def test_sarif_rule_guid_survives(self):
        src = '{"rules": [{"guid": "%s", "id": "G404"}]}' % self.UUID
        self.assertEqual(redact.redact(src), src)

    def test_dependency_check_source_uuid_survives(self):
        src = '{"vuln": {"source": "%s"}}' % self.UUID
        self.assertEqual(redact.redact(src), src)

    def test_identity_key_tolerates_whitespace_variants(self):
        for src in ('{"guid":"%s"}' % self.UUID,
                    '{"guid" :  "%s"}' % self.UUID):
            self.assertEqual(redact.redact(src), src, src)

    def test_a_snippet_field_is_still_masked(self):
        """gitleaks reports the secret under `text`. That must still be caught."""
        src = '{"snippet": {"text": "%s"}}' % self.UUID
        out = redact.redact(src)
        self.assertNotIn(self.UUID, out)
        self.assertIn("[REDACTED_UUID]", out)

    def test_a_bare_uuid_with_no_key_is_still_masked(self):
        out = redact.redact("generic-api-key detected: %s" % self.UUID)
        self.assertNotIn(self.UUID, out)

    def test_tree_walk_preserves_identity_uuids_by_key(self):
        """redact_tree() walks string LEAVES, so the key is not inside the string
        and the textual lookbehind cannot see it. The walker must carry the key
        down, or the fix works on one entry point and not the other -- which is
        the exact half-fix shape that caused the original leak."""
        src = {"rules": [{"guid": self.UUID, "id": "G404"}]}
        self.assertEqual(redact.redact_tree(src)["rules"][0]["guid"], self.UUID)

    def test_tree_walk_still_masks_a_snippet_uuid(self):
        src = {"snippet": {"text": self.UUID}}
        out = redact.redact_tree(src)
        self.assertNotIn(self.UUID, out["snippet"]["text"])

    def test_tree_walk_identity_exemption_is_uuid_only(self):
        """An identity key exempts a UUID, not arbitrary content: a real token
        parked under `source` is still masked."""
        secret = "ghp_" + "A" * 36
        out = redact.redact_tree({"source": secret})
        self.assertNotIn(secret, out["source"])

    def test_unknown_key_fails_closed_and_masks(self):
        """Only keys that explicitly name an identifier are exempt. Anything
        else -- including a key we have never seen -- is masked."""
        src = '{"apiKey": "%s"}' % self.UUID
        self.assertNotIn(self.UUID, redact.redact(src))


if __name__ == "__main__":
    unittest.main()


class TestOnlyThePemRuleMayCrossAQuote(unittest.TestCase):
    """#1639 P11 round 3 NF2: the flat pass is what a NON-JSON capture gets
    (spotbugs' XML) and what a stderr excerpt gets, and its safety argument --
    stated in `redact.py`, in `tool_capture._redact_capture` and in PANOPTICON.md --
    is that a match cannot run out of one field and into the next, because every
    pattern is anchored to a character class that excludes `"`.

    Exactly one rule is exempt: the PEM body, which MUST cross quotes (source
    code embeds a key one double-quoted literal per line) and is bounded by
    length instead. Nothing pinned any of that until now, so a future rule
    written with `[\\s\\S]`, a DOTALL `.`, or a class containing `"` could
    silently re-open #1639's structure defect on the one path that has no parse.

    The pattern list comes from the module, never a copy, and the corpus below
    must exercise every entry in it -- so a new rule that no sample matches
    fails `test_every_pattern_is_exercised_by_the_corpus` rather than slipping
    through this guard untested.
    """

    # One well-formed sample per rule in `redact._PATTERNS`. Not credentials:
    # every body is filler of the right shape and length.
    SAMPLES = (
        "ghp_" + "A" * 36,
        "github_pat_" + "b" * 40,
        "sk-" + "C" * 32,
        "Authorization: Bearer " + "D" * 24,
        fake_aws_key("1234567890ABCDEF"),
        "xoxb-1234567890-abcdefghij",
        "AIza" + "E" * 35,
        "GEMINI_API_KEY=" + "E" * 24,
        "xapp-1-" + "F" * 20,
        "https://hooks.slack.com/services/" + "T" * 9 + "/" + "B" * 9 + "/" + "Z" * 24,
        "glpat-" + "G" * 24,
        "npm_" + "H" * 36,
        "hf_" + "I" * 34,
        "pypi-" + "J" * 40,
        "SG." + "K" * 22 + "." + "L" * 43,
        "dop_v1_" + "a1b2c3d4" * 8,
        "sk_live_" + "M" * 24,
        "eyJ" + "N" * 12 + ".eyJ" + "O" * 12 + "." + "P" * 20,
        "postgres://svc_reports:Qfiller@db.internal:5432/app",
        fake_pem("MIIBfiller"),
        "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
    )

    def _pem_rule(self):
        """The one exempt rule, identified by its own source rather than by
        position, so reordering `_PATTERNS` cannot silently exempt another."""
        pem = [pat for pat, _repl in redact._PATTERNS
               if "PRIVATE KEY" in pat.pattern]
        self.assertEqual(len(pem), 1, "expected exactly one PEM rule: %s" % pem)
        return pem[0]

    def _probes(self, sample):
        """A quote INSIDE a token, and a quote between two of them -- the two
        shapes a JSON/XML field boundary actually takes."""
        mid = len(sample) // 2
        return (sample[:mid] + '"' + sample[mid:],
                sample + '", "' + sample)

    def test_no_rule_but_the_pem_body_matches_across_a_quote(self):
        pem = self._pem_rule()
        offenders = []
        for pat, _repl in redact._PATTERNS:
            if pat is pem:
                continue
            for sample in self.SAMPLES:
                for probe in self._probes(sample):
                    for m in pat.finditer(probe):
                        if '"' in m.group(0):
                            offenders.append((pat.pattern, m.group(0)[:80]))
        self.assertEqual(offenders, [],
                         "a rule other than the PEM body spans a quote: %s"
                         % offenders)

    def test_the_pem_rule_really_does_cross_a_quote(self):
        """Non-vacuity: the probe shape CAN express a crossing, so the guard
        above is capable of failing. This is also the behaviour round 2 restored
        -- a key quoted out of C/Java source one literal per line."""
        probe = ('KEY = ("%s\\n"\n'
                 '       "MIIBfiller\\n"\n'
                 '       "%s")' % (pem_begin(), pem_end()))
        m = self._pem_rule().search(probe)
        self.assertIsNotNone(m)
        self.assertIn('"', m.group(0))

    def test_every_pattern_is_exercised_by_the_corpus(self):
        """The guard above is only as good as its corpus: a rule that matches
        nothing here would be checked vacuously. Add a sample when you add a
        rule."""
        unexercised = [pat.pattern for pat, _repl in redact._PATTERNS
                       if not any(pat.search(s) for s in self.SAMPLES)]
        self.assertEqual(unexercised, [],
                         "add a well-formed sample for: %s" % unexercised)


class TestDiagnosticRedaction(unittest.TestCase):
    def test_private_keys_are_removed_before_head_and_tail_cuts(self):
        for limit in (200, 300, 400):
            for prefix_length in (0, limit - 40, limit - 10, limit + 20):
                for body_length, complete in ((2000, False), (2000, True), (20000, True)):
                    text = ("x" * prefix_length + pem_begin() + "\n" + "A" * body_length
                            + ("\n" + pem_end() if complete else ""))
                    for tail in (False, True):
                        with self.subTest(limit=limit, prefix=prefix_length,
                                          body=body_length, complete=complete, tail=tail):
                            out = redact.redact_diagnostic(text, limit, tail=tail)
                            self.assertNotIn("AAAA", out)
                            self.assertNotIn("-----BEGIN", out)
                            self.assertLessEqual(len(out), limit)

    def test_diagnostic_boundaries_and_ordinary_text(self):
        self.assertEqual(redact.redact_diagnostic("ordinary failure", 200), "ordinary failure")
        self.assertEqual(redact.redact_diagnostic("head middle tail", 4), "head")
        self.assertEqual(redact.redact_diagnostic("head middle tail", 4, tail=True), "tail")
        for limit in (0, -1):
            self.assertEqual(redact.redact_diagnostic("failure", limit, tail=True), "")
        self.assertEqual(redact.redact_diagnostic(None, 200), "")
        self.assertEqual(redact.redact_diagnostic(123, 200), "123")

    def test_complete_key_preserves_benign_suffix_and_existing_token_rules(self):
        text = "before " + fake_pem("A" * 2000) + " ordinary failure"
        self.assertEqual(redact.redact_diagnostic(text, 16, tail=True), "ordinary failure")
        text = "token " + "ghp_" + "A" * 36 + " ordinary failure"
        self.assertEqual(redact.redact_diagnostic(text, 400),
                         "token [REDACTED_TOKEN] ordinary failure")

    def test_scan_horizon_cannot_expose_key_body_or_partial_header(self):
        horizon = 4 * 1024 * 1024
        header = pem_begin()
        for cut in (3, 12, len(header) - 2, len(header) + 30):
            text = "x" * (horizon - cut) + header + "\n" + "A" * 2000
            out = redact.redact_diagnostic(text, 400, tail=True)
            self.assertNotIn("AAAA", out)
            self.assertNotIn("-----BEGIN", out)
            self.assertLessEqual(len(out), 400)

    def test_repeated_partial_header_near_matches_do_not_stall(self):
        # Isolate the regression so a quadratic regex cannot hang the test
        # runner. Eight seconds is deliberately generous for this 220 KiB
        # diagnostic, which takes only milliseconds with a single suffix check.
        code = """
from scripts.redact import redact_diagnostic
for text in ('x' * 220001, '-----BEGIN ' * 20000 + '1'):
    assert redact_diagnostic(text, 400, tail=True) == text[-400:]
"""
        result = subprocess.run(
            [sys.executable, "-c", code], cwd=os.path.join(REPO_ROOT, "skill"),
            capture_output=True, text=True, timeout=8, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_final_partial_header_is_removed_after_earlier_near_matches(self):
        for suffix in ("-----BEGIN PRIVATE KE", "-----BEGIN RSA PRIVATE KEY---\n"):
            text = "ordinary -----BEGIN invalid: " + suffix
            self.assertEqual(redact.redact_diagnostic(text, 400, tail=True),
                             "ordinary -----BEGIN invalid: [REDACTED_PRIVATE_KEY]")

    def test_general_and_tree_unterminated_contract_is_unchanged(self):
        text = "prefix " + pem_begin() + "\nAAAA KEEP THIS DIAGNOSTIC"
        self.assertEqual(redact.redact(text), text)
        self.assertEqual(redact.redact_tree({"text": text}), {"text": text})
        self.assertNotIn("AAAA", redact.redact_diagnostic(text, 400))


def _assert_repeated_jwt_prefix_is_linear():
    import time

    size = 256 * 1024
    plain = "q" * size
    prefix_run = ("eyJ" * ((size + 2) // 3))[:size]

    def elapsed(text):
        started = time.perf_counter()
        result = redact.redact(text)
        return time.perf_counter() - started, result

    plain_elapsed = max(elapsed(plain)[0] for _ in range(3))
    for candidate in (prefix_run, "x" + prefix_run[:-1]):
        prefix_elapsed, result = elapsed(candidate)
        assert result == candidate
        assert prefix_elapsed <= plain_elapsed * 20, (
            plain_elapsed, prefix_elapsed)


class TestJwtRedactionCost(unittest.TestCase):
    def test_masks_jwt_after_base64url_and_delimiter_prefixes(self):
        jwt = fake_jwt()
        for prefix in ("Bearer ", "token=", "token_", "jwt-", "x", "id9"):
            with self.subTest(prefix=prefix):
                out = redact.redact(prefix + jwt)
                self.assertIn("[REDACTED", out)
                self.assertNotIn(jwt, out)

    def test_linear_jwt_rule_matches_the_legacy_match_set(self):
        import re

        legacy = re.compile(
            r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\."
            r"[A-Za-z0-9_-]{10,}")
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
        valid_first = "eyJ" + "A" * 10
        valid_second = "eyJ" + "B" * 10
        first_segments = (
            valid_first,
            "eyJeyJ" + "A" * 10,
            "A" * 5 + valid_first,
            "eyJ" + "A" * 9,
            "A" * 20,
        )
        second_segments = (valid_second, "eyJ" + "B" * 9, "B" * 20)
        third_segments = ("C" * 10, "C" * 9)
        tails = (
            "",
            "." + "D" * 12,
            "." + "D" * 12 + "." + valid_first + "."
            + valid_second + "." + "E" * 10,
        )

        cases = []
        for prefix in ("", *alphabet):
            for first in first_segments:
                for second in second_segments:
                    for third in third_segments:
                        for tail in tails:
                            cases.append(
                                "!" + prefix + first + "." + second + "."
                                + third + tail + "?")
        cases.extend((
            valid_first + "." + valid_second + "." + "C" * 10
            + "." + valid_first + "." + valid_second + "." + "D" * 10,
            "A" * 20 + "." + valid_first + "." + valid_second + "." + "C" * 10,
            "short.." + valid_first + "." + valid_second + "." + "C" * 10,
        ))

        mismatches = []
        for text in cases:
            expected = legacy.sub("[REDACTED_JWT]", text)
            actual = redact._JWT_CHAINS.sub(redact._mask_jwt_chain, text)
            if actual != expected and len(mismatches) < 10:
                mismatches.append((text, expected, actual))
        self.assertGreaterEqual(len(cases), 5000)
        self.assertEqual(mismatches, [])

    def test_repeated_jwt_opening_prefix_is_roughly_linear(self):
        """#2986: compare equal-size inputs; the child deadline only keeps a
        reintroduced quadratic rule from stalling the entire test suite."""
        import multiprocessing

        context = multiprocessing.get_context("spawn")
        process = context.Process(target=_assert_repeated_jwt_prefix_is_linear)
        process.start()
        process.join(8)
        if process.is_alive():
            process.terminate()
            process.join()
            process.close()
            self.fail("256 KiB JWT prefix timing exceeded 8 seconds")
        exitcode = process.exitcode
        process.close()
        self.assertEqual(exitcode, 0)
