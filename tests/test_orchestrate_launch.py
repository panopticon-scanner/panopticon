"""Loop launch failure, budget, and output schema tests."""
import contextlib
import copy
import hashlib
import io
import json
import os
import shutil
import tempfile
from unittest import mock


import scripts.orchestrate as orchestrate
import scripts.run_manifest as run_manifest
import scripts._version as version
import scripts.runners.schema as runners_schema
import scripts.driver as driver
import scripts.html_report as html_report
import scripts.phases.engine as engine
import scripts.phases.review as review
import scripts.phases.persist as persist
import scripts.synth.coverage_io as coverage_io
import scripts.synth.render as render_mod
import scripts.phases.runio as runio
import scripts.phases.verify as verify
import scripts.runners.base as base
import scripts.runners.outage as outage
import scripts.probes.shape as shape_probe
from tests._test_helpers import (all_proven_artifact as _all_proven_artifact)
from tests._test_helpers import docker_probe_runner, write_host_evidence
from scripts import hosts


from tests.orchestrate_helpers import (_MidBatchGated, FakeRunner, LoopCase, _ALL_PROVEN)

def setUpModule():
    global _patch, _readiness_docker_patch
    _patch = mock.patch("scripts.host_probes.run_probes",
                        side_effect=lambda host, target, **kw: _all_proven_artifact(host))
    _patch.start()
    # #1637 P08: the `readiness` phase leads PHASES and fails closed on a
    # missing tools image, so every loop below would stop there instead of at
    # the checkpoint it is about. A fake runner, never a real daemon.
    _readiness_docker_patch = mock.patch(
        "scripts.phases.readiness_checks.DOCKER_RUNNER", docker_probe_runner())
    _readiness_docker_patch.start()


def tearDownModule():
    _patch.stop()
    _readiness_docker_patch.stop()


def _assert_the_probe_answer_fits(case, probe):
    """#3954: the probe asks for one exact answer, and that answer must be one the schema
    it launches under accepts, so a proven shape is the shape production replies take."""
    import jsonschema
    answer = json.loads(probe["prompt"].split(": ", 1)[1])
    with open(probe["output_schema"], encoding="utf-8") as stream:
        jsonschema.validate(answer, json.load(stream))
    case.assertTrue(answer)


class _MidBatchFixture:
    Gated = _MidBatchGated


TestAMidBatchHostOutage = _MidBatchFixture


class TestABudgetCapMidBatch(LoopCase):
    """#1760 (AGT-4265600920): the cap is re-read after every entry lands, not
    once per checkpoint.

    `--max-budget-usd` was compared with the ledger exactly once per `while`
    iteration, at the top and ahead of `guards.arm` -- and a checkpoint is ONE
    batch, so a whole review round (every pending cell, all of it charged)
    launched before the cap was looked at a second time. The guide meanwhile
    promises it "stops launching once the ledger's cumulative reported cost
    crosses it". Ten cells at `FakeRunner`'s $0.01 apiece against a $0.03 cap
    is the shape: the third result reaches it, and what launches after that
    must be the pool, not the checkpoint.
    """

    FLOOR = ("SEC", "COD", "ARC", "TST", "QAL", "AGT", "DAT", "OPS", "ACC", "LNG")
    WIDTH = 2
    BUDGET = "0.03"          # three of FakeRunner's $0.01 entries, exactly
    # Written by hand, exactly as `json.dumps` with its defaults emits it: the
    # decoder ACCEPTS the bare `NaN` token, which is how an unreadable cost
    # reaches a budget comparison (#1648). `money.ledger_text` never writes one.
    POISON = ('{"cost_usd": NaN, "entry_id": "review-app-SEC", "error": null, '
              '"ok": true, "phase": "review", "usage": {}}')

    class Paid(TestAMidBatchHostOutage.Gated):
        """Every cell answers and is charged `FakeRunner`'s $0.01.

        Subclassed off `TestAMidBatchHostOutage.Gated` rather than gated a
        third time by hand: from index two on, a launch does not come back
        until the LOOP has ledgered every result before it, so "what the
        short-circuit stopped" is a fact rather than a thread race -- two
        workers answering instantly outrun a consumer that persists, ledgers
        and counts each reply. The one worker turnover the loop allows between
        a result's ledger line and the `stop` question after it is the explicit
        `+ 1` in the bound below.

        `poison` is an unreadable cost appended from INSIDE the batch, while it
        is in flight: the pre-loop seam is `SeededLedger`'s, already covered.
        """

        def __init__(self, floor, poison=None):
            super().__init__(floor, None)
            self.poison = poison

        def run_entry(self, entry, env):
            index = self._index(entry)
            if index is not None and index >= 2:
                self._await_ledger(index)
            result = super().run_entry(entry, env)
            if self.poison and entry["id"] == self.order[0]:
                path = os.path.join(self.run_dir, base.LEDGER_FILE)
                if isinstance(self.poison, bytes):      # a byte the decoder refuses
                    with open(path, "ab") as fh:
                        fh.write(self.poison + b"\n")
                else:
                    with open(path, "a", encoding="utf-8") as fh:
                        fh.write(self.poison + "\n")
            return result

    def _run(self, d, floor, runner, *extra):
        """`LoopCase._run_loop` with this run's stderr kept and the cap set --
        the same seam `TestAMidBatchHostOutage._run` uses, because the stop
        announces itself there and `_run_loop`'s own redirect throws it away."""
        err = io.StringIO()
        with contextlib.ExitStack() as es:
            es.enter_context(mock.patch.object(
                orchestrate, "_after_first_run",
                side_effect=lambda rr: self._seed_coverage(rr, floor)))
            es.enter_context(mock.patch("scripts.runners.base.runner_for", return_value=runner))
            es.enter_context(contextlib.redirect_stdout(io.StringIO()))
            es.enter_context(contextlib.redirect_stderr(err))
            status = orchestrate.loop(self._args(
                d, "--concurrency", str(self.WIDTH),
                "--max-budget-usd", self.BUDGET, *extra))
        return status, err.getvalue()

    def _reviews(self, runner):
        return [x for x in runner.launched if x.startswith("review-")]

    def test_the_cap_stops_the_batch_instead_of_launching_the_checkpoint(self):
        d, floor = self._repo(floor=self.FLOOR)
        runner = self.Paid(self.FLOOR)
        status, err = self._run(d, floor, runner)
        reviews = self._reviews(runner)
        self.assertEqual(sorted(reviews), sorted(set(reviews)), "a cell was launched twice")
        self.assertLess(len(reviews), len(self.FLOOR), reviews)
        # the three $0.01 results that reach $0.03 + the pool that was already
        # running (width) + the one worker that can turn over while the loop is
        # still persisting, ledgering and counting the result that trips it
        self.assertLessEqual(len(reviews), 3 + self.WIDTH + 1, reviews)
        unlaunched = len(self.FLOOR) - len(reviews)
        self.assertGreaterEqual(unlaunched, 2, reviews)
        # the stop's own line says which of the three rules fired, and a cap is
        # not a failure: "0 host-class failure(s)" would send the operator to
        # wait out a host that is perfectly healthy
        self.assertIn("driver loop: stopped launching after the --max-budget-usd cap; "
                      "%d of %d entries not launched" % (unlaunched, len(self.FLOOR)), err)
        self.assertNotIn("host-class failure(s)", err)
        self.assertNotIn("identical instant failure", err)
        # ...and the run still ends on the gate that always ended it, one
        # iteration later, once the batch has drained
        self.assertEqual("error", status["status"], status)
        self.assertIn("--max-budget-usd %s reached" % self.BUDGET, status["message"])
        self.assertIn("dispatch-ledger.jsonl", status["message"])

    def test_a_cost_it_cannot_read_stops_launching_rather_than_carrying_on(self):
        # `iter_batch` reads a `stop` that RAISES as "carry on", so the
        # `LedgerCorrupt` the top-of-iteration gate turns into an `error`
        # status has to answer True here instead of escaping: a predicate that
        # raised would be swallowed and the rest of the checkpoint launched and
        # paid for -- #1648's fail-open again, one level down.
        d, floor = self._repo(floor=self.FLOOR)
        runner = self.Paid(self.FLOOR, poison=self.POISON)
        status, err = self._run(d, floor, runner)
        reviews = self._reviews(runner)
        self.assertLess(len(reviews), len(self.FLOOR), reviews)
        # No tight upper bound here, unlike the case above: the unreadable row
        # is itself a ledger LINE, and the fixture's gate counts lines, so it
        # is one looser for as long as that row is on disk.
        self.assertGreaterEqual(len(self.FLOOR) - len(reviews), 2, reviews)
        self.assertIn("stopped launching after an unreadable ledger cost", err)
        self.assertNotIn("--max-budget-usd cap", err)
        self.assertEqual("error", status["status"], status)
        self.assertIn("ledger corrupt at line", status["message"])
        self.assertIn("refusing to spend past an unreadable cost", status["message"])

    def test_a_cost_it_cannot_decode_stops_launching_rather_than_carrying_on(self):
        # The catch has to be as wide as the promise: a non-UTF-8 byte in the
        # ledger raises UnicodeDecodeError out of `total_cost`, not
        # LedgerCorrupt, and `iter_batch` would read that raise as "carry on"
        # -- the gate failing OPEN for exactly the case it exists for.
        d, floor = self._repo(floor=self.FLOOR)
        runner = self.Paid(self.FLOOR, poison=b'{"cost_usd": "0.01", "entry_id": "\xff"}')
        status, err = self._run(d, floor, runner)
        reviews = self._reviews(runner)
        self.assertLess(len(reviews), len(self.FLOOR), reviews)
        self.assertGreaterEqual(len(self.FLOOR) - len(reviews), 2, reviews)
        self.assertIn("stopped launching after an unreadable ledger cost", err)
        self.assertNotIn("--max-budget-usd cap", err)
        self.assertEqual("error", status["status"], status)


class TestTheOutputSchemaShapeProof(LoopCase):
    """#1732 part 1, where it belongs: inside the loop, under the guards.

    `probe_cli_flags` reads `<cli> --help` and answers whether the flag is
    ADVERTISED. Run 14 proved a name is not a contract: the CLI advertised
    `--json-schema`, the driver handed it the schema's PATH where it wants the
    TEXT, and 309 launches went to that gap. The other half is one real launch
    — and it happens HERE, after `Guards.arm(pending)`, so it is confined by
    this batch's own read scope and write allowlist and the settings file its
    argv names has been written. At posture time it would have been an
    unconfined turn naming a file that did not exist yet.
    """

    FLOOR = ("SEC", "COD")
    ADVERTISED = {hosts.OUTPUT_SCHEMA: {"flag": "--json-schema", "advertised": True,
                                        "detail": "`claude --help` advertises it"}}
    POSTURE = dict(_ALL_PROVEN, **{hosts.ARTIFACT_WRITE_GUARD: hosts.UNKNOWN})

    def _repo(self, floor=FLOOR, cli_flags=None):
        d, floor = super()._repo(floor=floor)
        # What the `--help` READ found. Driven through `run_probes` for the
        # whole loop, because `driver.run` reassesses on every iteration and
        # would otherwise overwrite a seeded answer with whatever this
        # machine's PATH holds -- a different measurement, tested in
        # tests/probes/test_common.py, and not the subject here.
        # DEEP copies, both here and in `_posture`: `prove_output_schema_shape`
        # writes its verdict INTO the fact it read, so a fixture that handed
        # out the class constant itself would carry one test's verdict into
        # every later test in this class.
        self.flags = copy.deepcopy(self.ADVERTISED if cli_flags is None else cli_flags)
        write_host_evidence(d, self.POSTURE, cli_flags=copy.deepcopy(self.flags))
        return d, floor

    def _posture(self, *_a, **_k):
        """A posture whose write guard is NOT proven, which is what makes a
        review cell `return_json` (`requests.delivery`: a template that grants
        Write, on a host that cannot prove it mediates one, returns its
        findings instead of self-writing). That is the shape run 14 failed in
        -- its 103 tool advisors return their verdicts -- and the only shape
        in which an entry carries `output_schema` at all."""
        return {"schema_version": 1, "host": "claude", "probed_at": "2026-09-20T00:00:00Z",
                "capabilities": {c: {"state": self.POSTURE[c], "by": "fixture",
                                     "detail": "fixture"}
                                 for c in hosts.CAPABILITIES},
                hosts.CLI_FLAGS: copy.deepcopy(self.flags)}

    class Schemed(FakeRunner):
        """A family whose CLI takes the flag, and whose probe launch answers
        however the test says. Every launch records the entry it saw, so what
        reached the argv is a fact rather than an inference."""

        OUTPUT_SCHEMA_FLAG = ("--json-schema",)

        def __init__(self, verdict="ok", host="claude"):
            super().__init__(host)
            self.verdict = verdict
            self.seen = []
            self.bounds = []
            self.probe_armed = []
            # The two per-launch bounds a real family carries: the loop only
            # SETS them when the operator passed a flag, so a fake that did
            # not declare them could not show that the probe's own bounds are
            # put back.
            self.max_turns, self.entry_timeout = 60, 1800
            self.runner = lambda *a, **k: None      # the injected launcher seam

        def run_entry(self, entry, env):
            self.seen.append(dict(entry))
            self.bounds.append((self.max_turns, self.entry_timeout))
            if entry["id"] != shape_probe.PROBE_ENTRY_ID:
                return super().run_entry(entry, env)
            # #3256: recorded HERE. This branch returns before `FakeRunner.run_entry`, so
            # `armed_at_launch` never sees the probe; its first row is the first ordinary cell.
            # A test that launches the prover directly never ran `prepare`: no guards to read.
            self.probe_armed.append(self.arming() if hasattr(self, "settings_path") else None)
            self.runner(["claude", "-p"])           # the CLI really started
            if self.verdict == "ok":
                return base.RunResult(entry_id=entry["id"], ok=True, text='{"ok": true}',
                                      usage={}, cost_usd=None, model=None,
                                      session_id=None, denials=[], error=None)
            if self.verdict == "refuse":
                return base.RunResult.failed(
                    entry["id"], "claude -p printed no JSON envelope (exit 1)",
                    stderr="--json-schema is not valid JSON")
            raise base.LaunchRefused("the suite must never launch the real claude")

        def probe_launches(self):
            return [e for e in self.seen if e["id"] == shape_probe.PROBE_ENTRY_ID]

        def cells(self):
            return [e for e in self.seen if e["id"] != shape_probe.PROBE_ENTRY_ID]

    def _run(self, d, floor, runner, *extra, seed=True):
        err = io.StringIO()
        with contextlib.ExitStack() as es:
            es.enter_context(mock.patch.object(
                orchestrate, "_after_first_run",
                side_effect=lambda rr: seed and self._seed_coverage(rr, floor)))
            es.enter_context(mock.patch("scripts.runners.base.runner_for", return_value=runner))
            es.enter_context(mock.patch("scripts.host_probes.run_probes",
                                        side_effect=self._posture))
            es.enter_context(contextlib.redirect_stdout(io.StringIO()))
            es.enter_context(contextlib.redirect_stderr(err))
            return orchestrate.loop(self._args(d, "--allow-unenforced", *extra)), err.getvalue()

    def _fact(self, d):
        return runio._load_json(
            runio._pano(d, runio.HOST_CAPABILITIES))[hosts.CLI_FLAGS][hosts.OUTPUT_SCHEMA]

    def test_the_proof_launches_once_and_records_its_verdict(self):
        d, floor = self._repo()
        runner = self.Schemed()
        status, _err = self._run(d, floor, runner)
        self.assertEqual("complete", status["status"], status)
        self.assertEqual(1, len(runner.probe_launches()))
        self.assertEqual(hosts.SHAPE_PROVEN, self._fact(d)[hosts.SHAPE])

    def test_the_probe_is_launched_under_the_armed_guards(self):
        # The whole reason it moved here. `probe_armed` is written by the
        # fake from the guard files themselves, inside the probe's own branch,
        # so this is the real arming state at the moment of the probe's launch.
        d, floor = self._repo()
        runner = self.Schemed()
        self._run(d, floor, runner)
        self.assertEqual([(True, True)], runner.probe_armed)
        # ...and its own entry is NOT one of the armed grants, so the out_file
        # it names could not be written even if it tried
        probe = runner.probe_launches()[0]
        self.assertNotIn(probe["id"], [e["id"] for e in runner.cells()])
        self.assertFalse(os.path.exists(probe["out_file"]))

    def test_the_probe_clones_a_real_cells_binding_and_its_own_bounds(self):
        d, floor = self._repo()
        runner = self.Schemed()
        self._run(d, floor, runner)
        probe, cell = runner.probe_launches()[0], runner.cells()[0]
        self.assertEqual(cell["agent"], probe["agent"])
        self.assertEqual(cell["enforced"], probe["enforced"])
        self.assertEqual(cell["model"], probe["model"])
        self.assertEqual(cell["scope"], probe["scope"])
        self.assertEqual(shape_probe.PROBE_ENTRY_ID, probe["id"])
        # one turn for the probe, and the batch's own bound put back after it
        self.assertEqual((shape_probe.PROBE_MAX_TURNS, shape_probe.PROBE_ENTRY_TIMEOUT),
                         runner.bounds[0])
        self.assertNotEqual(shape_probe.PROBE_MAX_TURNS, runner.bounds[1][0])

    def test_codex_proves_each_projection_a_batch_hands_not_the_toy_schema(self):
        # #3958 T1: an ordinary cell is proven by the base review projection, a cell handed
        # a list by the targeted one -- each with a prompt whose answer it accepts.
        d, run_dir, cell = self._codex_run()
        targeted = self._targeted_cell(run_dir)
        runner, verdict = self._prove(d, run_dir, cell, targeted)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])
        probes = runner.probe_launches()
        self.assertEqual(2, len(probes))
        base, aimed = probes
        self.assertEqual(self._published_bytes("review-cell-generation-schema.json"),
                         self._bytes(base["output_schema"]))
        self.assertEqual(shape_probe.PRODUCTION_PROBE_PROMPT, base["prompt"])
        # #3961: the proof launches the targeted projection pinned to the probe's own list,
        # and its answer echoes that list; the stamp's digest is of those pinned bytes.
        self.assertEqual(self._pinned(persist.PROBE_TARGETS),
                         json.loads(self._bytes(aimed["output_schema"])))
        self.assertIn('"targeted_review":["probe.c"]', aimed["prompt"])
        self.assertEqual(hashlib.sha256(self._bytes(aimed["output_schema"])).hexdigest(),
                         self._shape_stamp(d, targeted=True)["schema_sha256"])
        # #3961 review: the pin is recorded at proof time, on the targeted stamp only.
        self.assertIs(True, self._shape_stamp(d, targeted=True)[hosts.SHAPE_PINNED])
        self.assertNotIn(hosts.SHAPE_PINNED, self._shape_stamp(d))
        for probe in probes:
            self.assertIn('"findings"', probe["prompt"])
            _assert_the_probe_answer_fits(self, probe)
        self.assertEqual("review-cell-generation-schema.json",
                         self._shape_stamp(d)["schema"])
        self.assertEqual(persist.TARGETED_REVIEW_GENERATION_SCHEMA,
                         self._shape_stamp(d, targeted=True)["schema"])

    # ---- #3958: one stamp per schema, naming the bytes it proved ------------------

    def _codex_run(self):
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        run_manifest.write_manifest(
            d, {"run_id": "r" * 8, "host": "codex", "created": "2026-10-30"})
        run_dir = os.path.join(d, ".panopticon", "runs", "t")
        os.makedirs(run_dir)
        runio._write_json(os.path.join(run_dir, runio.HOST_CAPABILITIES), {hosts.CLI_FLAGS: {
            hosts.OUTPUT_SCHEMA: {"flag": "--output-schema", "advertised": True,
                                  "detail": "fixture"}}})
        cell = {
            "id": "review-app-COD", "delivery": "return_json",
            "agent": "panopticon-domain-panel", "model": "gpt-5", "enforced": True,
            "scope": {"files": [], "dirs": [], "reads": []}, "prompt": "p",
            "output_schema": persist.generation_schema({
                "out_file": os.path.join(run_dir, "findings-app-COD.json")}),
        }
        return d, run_dir, cell

    def _targeted_cell(self, run_dir, targets=("src/a.c",), group="app"):
        out_file = os.path.join(run_dir, "findings-%s-SEC.json" % group)
        return {
            "id": "review-%s-SEC" % group, "delivery": "return_json",
            "agent": "panopticon-domain-panel", "model": "gpt-5", "enforced": True,
            "scope": {"files": [], "dirs": [], "reads": []}, "prompt": "p",
            "targeted_review": list(targets),
            "output_schema": persist.generation_schema(
                {"out_file": out_file, "targeted_review": list(targets)}),
        }

    @staticmethod
    def _bytes(path):
        with open(path, "rb") as stream:
            return stream.read()

    def _published_bytes(self, name):
        return self._bytes(version.reference_path(name))

    def _pinned(self, paths):
        template = json.loads(self._published_bytes(persist.TARGETED_REVIEW_GENERATION_SCHEMA))
        return persist.pinned_targeted_schema(template, paths)

    def _stamp_shape(self, d, targeted=False, **fields):
        key = (run_manifest.OUTPUT_SCHEMA_SHAPE_TARGETED if targeted
               else run_manifest.OUTPUT_SCHEMA_SHAPE)
        run_manifest.record_artifact_stamp(d, run_manifest.load_manifest(d), key, **fields)

    def _shape_stamp(self, d, targeted=False):
        key = (run_manifest.OUTPUT_SCHEMA_SHAPE_TARGETED if targeted
               else run_manifest.OUTPUT_SCHEMA_SHAPE)
        return run_manifest.artifact_stamp(run_manifest.load_manifest(d), key)

    def _prove(self, d, run_dir, *cells, runner=None):
        runner = runner or self.Schemed(host="codex")
        verdict = orchestrate.loop_batch.prove_output_schema_shape(
            run_dir, "codex", runner, list(cells), lambda entry: {}, d)
        return runner, verdict

    def _base_identity(self):
        data = self._published_bytes("review-cell-generation-schema.json")
        return {"schema": "review-cell-generation-schema.json",
                "schema_sha256": hashlib.sha256(data).hexdigest()}

    class ReadsItsSchema(Schemed):
        """A provider that reads the schema file its probe launch names -- the bytes the
        stamp must be bound to -- and refuses a schema that is not JSON. `at_launch` runs
        at the launch seam, before the read."""

        def __init__(self, at_launch=None, **kwargs):
            super().__init__(**kwargs)
            self.read, self.at_launch = [], at_launch

        def run_entry(self, entry, env):
            if entry["id"] == shape_probe.PROBE_ENTRY_ID:
                if self.at_launch:
                    self.at_launch(entry)
                with open(entry["output_schema"], "rb") as stream:
                    data = stream.read()
                self.read.append(data)
                try:
                    json.loads(data)
                    self.verdict = "ok"
                except ValueError:
                    self.verdict = "refuse"
            return super().run_entry(entry, env)

    def _private_reference(self):
        """A copy of skill/reference/ this test may corrupt, named by every resolver."""
        tree = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tree, ignore_errors=True)
        root = os.path.join(tree, "reference")
        shutil.copytree(version.reference_path(), root)
        patcher = mock.patch.object(version, "reference_path",
                                    lambda *parts: os.path.join(root, *parts))
        patcher.start()
        self.addCleanup(patcher.stop)
        return root

    def test_the_stamp_names_the_schema_and_bytes_it_proved(self):
        d, run_dir, cell = self._codex_run()
        self._prove(d, run_dir, cell)
        stamp = self._shape_stamp(d)
        self.assertEqual(hosts.SHAPE_PROVEN, stamp[hosts.SHAPE])
        self.assertEqual(self._base_identity(),
                         {k: stamp[k] for k in ("schema", "schema_sha256")})
        self.assertIsNone(self._shape_stamp(d, targeted=True))   # no cell handed a list

    def test_a_healthy_targeted_schema_does_not_cover_a_refused_base(self):
        # #3958 T1, as ruled: the base file is corrupt, the targeted one healthy.
        root = self._private_reference()
        with open(os.path.join(root, "review-cell-generation-schema.json"), "w",
                  encoding="utf-8") as stream:
            stream.write("{ corrupted")
        d, run_dir, cell = self._codex_run()
        targeted = self._targeted_cell(run_dir)
        runner = self.ReadsItsSchema(host="codex")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self._prove(d, run_dir, cell, targeted, runner=runner)
        self.assertEqual(hosts.SHAPE_REFUTED, self._shape_stamp(d)[hosts.SHAPE])
        self.assertEqual(hosts.SHAPE_PROVEN, self._shape_stamp(d, targeted=True)[hosts.SHAPE])
        self.assertNotIn("output_schema", cell)                  # ordinary: no flag
        self.assertEqual(self._pinned(["src/a.c"]),                 # targeted: keeps it,
                         json.loads(self._bytes(targeted["output_schema"])))  # pinned
        self.assertIn("REFUSED", err.getvalue())

    def test_each_targeted_cell_is_handed_the_projection_pinned_to_its_own_list(self):
        # #3961: one proof for the targeted shape; each cell launches its own pinned copy.
        d, run_dir, cell = self._codex_run()
        one = self._targeted_cell(run_dir, ["src/a.c"], group="app")
        two = self._targeted_cell(run_dir, ["lib/b.c", "lib/c.c"], group="lib")
        runner, verdict = self._prove(d, run_dir, cell, one, two)
        self.assertEqual(2, len(runner.probe_launches()))        # base + targeted, once each
        for entry, targets in ((one, ["src/a.c"]), (two, ["lib/b.c", "lib/c.c"])):
            path = entry["output_schema"]
            self.assertEqual(runners_schema.admitted_snapshot(path), path)
            self.assertEqual(self._pinned(targets), json.loads(self._bytes(path)))
        self.assertNotEqual(one["output_schema"], two["output_schema"])
        self.assertEqual(self._published_bytes("review-cell-generation-schema.json"),
                         self._bytes(cell["output_schema"]))     # no list: the base, unpinned

    def test_a_cell_whose_pinned_copy_cannot_be_stored_launches_without_the_flag(self):
        d, run_dir, cell = self._codex_run()
        one = self._targeted_cell(run_dir, ["src/a.c"], group="app")
        two = self._targeted_cell(run_dir, ["lib/b.c"], group="lib")
        real = runners_schema.store_snapshot

        def store(data):
            return None if b"lib/b.c" in data else real(data)
        err = io.StringIO()
        with mock.patch.object(runners_schema, "store_snapshot", side_effect=store), \
                contextlib.redirect_stderr(err):
            self._prove(d, run_dir, cell, one, two)
        self.assertNotIn("output_schema", two)
        self.assertEqual(self._pinned(["src/a.c"]), json.loads(self._bytes(one["output_schema"])))
        self.assertIn("could not be snapshotted", err.getvalue())
        stamp = run_manifest.artifact_stamp(run_manifest.load_manifest(d),
                                            run_manifest.OUTPUT_SCHEMA_SNAPSHOT_REFUSED)
        self.assertEqual(persist.TARGETED_REVIEW_GENERATION_SCHEMA, stamp["schema"])

    def _pin_under_cap(self, targets, cap):
        """Prove one targeted cell with the snapshot cap at `cap(size)`, where `size(values)`
        is the length of that cell's pinned copy, values pinned or not."""
        d, run_dir, cell = self._codex_run()
        one = self._targeted_cell(run_dir, targets)
        template = json.loads(self._published_bytes(persist.TARGETED_REVIEW_GENERATION_SCHEMA))

        def size(values):
            return len(json.dumps(persist.pinned_targeted_schema(template, targets,
                                                                 values=values),
                                  ensure_ascii=True, separators=(",", ":")))
        self.assertLess(size(False), size(True))
        err = io.StringIO()
        with mock.patch.object(runners_schema, "INLINE_SCHEMA_MAX", cap(size)), \
                contextlib.redirect_stderr(err):
            self._prove(d, run_dir, cell, one)
            handed = (json.loads(self._bytes(one["output_schema"]))
                      if one.get("output_schema") else None)
        return d, template, handed, err.getvalue()

    def test_a_pinned_copy_too_large_to_store_pins_the_count_instead(self):
        # #3961 review: escaped paths can outgrow the snapshot cap inside the enum-text
        # limit; the cell keeps a count-pinned constraint rather than losing the flag.
        targets = ["src/a.c", "src/b.c"]
        _d, template, handed, _err = self._pin_under_cap(targets, lambda size: size(True) - 1)
        self.assertEqual(persist.pinned_targeted_schema(template, targets, values=False), handed)
        echo = handed["properties"]["targeted_review"]
        self.assertEqual((2, 2), (echo["minItems"], echo["maxItems"]))
        self.assertNotIn("enum", echo["items"])

    def test_a_pinned_copy_exactly_at_the_cap_keeps_its_paths(self):
        targets = ["src/a.c", "src/b.c"]
        _d, template, handed, _err = self._pin_under_cap(targets, lambda size: size(True))
        self.assertEqual(persist.pinned_targeted_schema(template, targets), handed)
        self.assertEqual(targets, handed["properties"]["targeted_review"]["items"]["enum"])

    def test_a_cell_whose_count_only_copy_is_too_large_loses_the_flag_and_is_counted(self):
        # Ten paths: the count-only copy is two digits longer than the probe's one-path
        # copy, so the probe still fits and only this cell is refused.
        targets = ["src/f%d.c" % i for i in range(10)]
        d, _template, handed, err = self._pin_under_cap(targets, lambda size: size(False) - 1)
        self.assertIsNone(handed)
        self.assertIn("could not be snapshotted", err)
        stamp = run_manifest.artifact_stamp(run_manifest.load_manifest(d),
                                            run_manifest.OUTPUT_SCHEMA_SNAPSHOT_REFUSED)
        self.assertEqual(persist.TARGETED_REVIEW_GENERATION_SCHEMA, stamp["schema"])
        # No targeted cell kept the flag, so no targeted proof was owed.
        self.assertIsNone(self._shape_stamp(d, targeted=True))

    def test_a_proof_that_cannot_be_pinned_takes_the_flag_off_every_targeted_cell(self):
        d, run_dir, cell = self._codex_run()
        one = self._targeted_cell(run_dir, ["src/a.c"])
        real = runners_schema.store_snapshot

        def store(data):
            return None if b"probe.c" in data else real(data)
        with mock.patch.object(runners_schema, "store_snapshot", side_effect=store), \
                contextlib.redirect_stderr(io.StringIO()):
            runner, _verdict = self._prove(d, run_dir, cell, one)
        self.assertNotIn("output_schema", one)
        self.assertEqual(1, len(runner.probe_launches()))        # the base proof only
        self.assertIsNone(self._shape_stamp(d, targeted=True))

    def test_a_targeted_stamp_from_before_the_pin_is_measured_again(self):
        # A #3958 stamp hashed the unpinned file; the pinned bytes are a different schema.
        d, run_dir, cell = self._codex_run()
        template = self._published_bytes(persist.TARGETED_REVIEW_GENERATION_SCHEMA)
        self._stamp_shape(d, targeted=True, shape=hosts.SHAPE_PROVEN, shape_detail="unpinned",
                          schema=persist.TARGETED_REVIEW_GENERATION_SCHEMA,
                          schema_sha256=hashlib.sha256(template).hexdigest())
        runner, _verdict = self._prove(d, run_dir, self._targeted_cell(run_dir))
        self.assertEqual(1, len(runner.probe_launches()))
        self.assertNotEqual("unpinned", self._shape_stamp(d, targeted=True)[hosts.SHAPE_DETAIL])

    def test_the_stamp_digest_is_the_bytes_the_provider_read(self):
        # #3958 T4a: the published file is replaced at the launch seam. The provider reads
        # the private snapshot, so what it read is what the stamp names -- and every cell
        # of the batch hands that same snapshot.
        root = self._private_reference()
        published = os.path.join(root, "review-cell-generation-schema.json")
        original = self._bytes(published)

        def swap(_entry):
            with open(published, "w", encoding="utf-8") as stream:
                json.dump({"type": "object", "title": "swapped"}, stream)
        d, run_dir, cell = self._codex_run()
        runner = self.ReadsItsSchema(at_launch=swap, host="codex")
        self._prove(d, run_dir, cell, runner=runner)
        self.assertEqual([original], runner.read)
        stamp = self._shape_stamp(d)
        self.assertEqual(hashlib.sha256(runner.read[0]).hexdigest(), stamp["schema_sha256"])
        self.assertNotEqual(hashlib.sha256(self._bytes(published)).hexdigest(),
                            stamp["schema_sha256"])
        self.assertEqual(original, self._bytes(cell["output_schema"]))
        self.assertEqual(runners_schema.admitted_snapshot(cell["output_schema"]),
                         cell["output_schema"])
        # The next batch snapshots the new bytes, so its proof is owed again.
        again = self._codex_run()[2]
        again_runner, verdict = self._prove(d, run_dir, again)
        self.assertEqual(1, len(again_runner.probe_launches()))
        self.assertNotEqual(stamp["schema_sha256"], self._shape_stamp(d)["schema_sha256"])

    def test_a_batch_that_cannot_snapshot_is_recorded_as_unconstrained(self):
        # #3958 review: after a proven stamp, a later batch whose schema cannot be
        # snapshotted launches without the flag; the run says so, durably.
        d, run_dir, cell = self._codex_run()
        self._prove(d, run_dir, cell)
        self.assertEqual(hosts.SHAPE_PROVEN, self._shape_stamp(d)[hosts.SHAPE])
        later = self._codex_run()[2]
        err = io.StringIO()
        with mock.patch.object(runners_schema, "snapshot_schema", return_value=None), \
                contextlib.redirect_stderr(err):
            runner, verdict = self._prove(d, run_dir, later)
        self.assertNotIn("output_schema", later)
        self.assertEqual([], runner.probe_launches())
        self.assertIn("could not be snapshotted", err.getvalue())
        stamp = run_manifest.artifact_stamp(run_manifest.load_manifest(d),
                                            run_manifest.OUTPUT_SCHEMA_SNAPSHOT_REFUSED)
        self.assertEqual("review-cell-generation-schema.json", stamp["schema"])
        fact = runio._load_json(os.path.join(run_dir, runio.HOST_CAPABILITIES))[
            hosts.CLI_FLAGS][hosts.OUTPUT_SCHEMA]
        self.assertEqual("review-cell-generation-schema.json",
                         fact[hosts.SHAPE_SNAPSHOT_REFUSED])
        self.assertEqual(hosts.SHAPE_PROVEN, self._shape_stamp(d)[hosts.SHAPE])  # untouched

    def test_a_run_resumed_across_the_upgrade_proves_its_schema_once(self):
        # A stamp from before #3958 names no schema.
        d, run_dir, cell = self._codex_run()
        self._stamp_shape(d, shape=hosts.SHAPE_PROVEN, shape_detail="old build")
        runner, verdict = self._prove(d, run_dir, cell)
        self.assertEqual(1, len(runner.probe_launches()))
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])
        stamp = self._shape_stamp(d)
        self.assertEqual(self._base_identity()["schema_sha256"], stamp["schema_sha256"])
        self.assertNotEqual("old build", stamp[hosts.SHAPE_DETAIL])
        again, verdict = self._prove(d, run_dir, self._codex_run()[2])
        self.assertEqual([], again.probe_launches())
        self.assertIsNone(verdict)

    def test_a_resumed_refusal_is_one_probe_and_a_durable_refuted_stamp(self):
        # #3958 T4b (mutant P16): a legacy proven stamp, a provider refusal, then a retry.
        d, run_dir, cell = self._codex_run()
        self._stamp_shape(d, shape=hosts.SHAPE_PROVEN, shape_detail="old build")

        class Refuses(self.Schemed):
            def run_entry(self, entry, env):
                self.seen.append(dict(entry))
                if entry["id"] != shape_probe.PROBE_ENTRY_ID:
                    return base.RunResult(entry_id=entry["id"], ok=True, text="{}", usage={},
                                          cost_usd=None, model=None, session_id=None,
                                          denials=[], error=None)
                self.runner(["codex", "exec"])
                return base.RunResult.failed(
                    entry["id"], "invalid schema",
                    host_error={"type": "invalid_request_error", "code": "invalid_json_schema",
                                "message": "Invalid schema for response_format"})
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            first = Refuses(host="codex")
            _r, verdict = self._prove(d, run_dir, cell, runner=first)
            retry = Refuses(host="codex")
            _r, again = self._prove(d, run_dir, self._codex_run()[2], runner=retry)
        self.assertEqual(hosts.SHAPE_REFUTED, verdict[hosts.SHAPE])
        self.assertEqual(1, len(first.probe_launches()) + len(retry.probe_launches()))
        self.assertIsNone(again)
        stamp = run_manifest.artifact_stamp(run_manifest.load_manifest(d),
                                            run_manifest.OUTPUT_SCHEMA_SHAPE)
        self.assertEqual(hosts.SHAPE_REFUTED, stamp[hosts.SHAPE])
        self.assertEqual(self._base_identity()["schema_sha256"], stamp["schema_sha256"])

    def test_a_stamp_for_another_digest_of_the_same_file_is_measured_again(self):
        d, run_dir, cell = self._codex_run()
        identity = self._base_identity()
        self._stamp_shape(d, shape=hosts.SHAPE_PROVEN, shape_detail="before",
                          schema=identity["schema"], schema_sha256="0" * 64)
        runner, _verdict = self._prove(d, run_dir, cell)
        self.assertEqual(1, len(runner.probe_launches()))
        self.assertEqual(identity["schema_sha256"], self._shape_stamp(d)["schema_sha256"])

    def test_a_refuted_stamp_is_never_measured_again_nor_replaced(self):
        for prior in ({}, {"schema": "review-cell-generation-schema.json",
                           "schema_sha256": "0" * 64}):
            with self.subTest(prior=prior):
                d, run_dir, cell = self._codex_run()
                self._stamp_shape(d, shape=hosts.SHAPE_REFUTED, shape_detail="refused", **prior)
                runner, verdict = self._prove(d, run_dir, cell)
                self.assertEqual([], runner.probe_launches())
                self.assertIsNone(verdict)
                self.assertEqual(hosts.SHAPE_REFUTED, self._shape_stamp(d)[hosts.SHAPE])

    def test_the_supersede_predicate_never_lets_a_refuted_stamp_go(self):
        # #3958, the carve-out's guard: a refuted stamp is never replaced, whatever the
        # schemas; a stamp is replaced only when it names a different schema identity;
        # and with no identity on the current side nothing is replaced.
        superseded = orchestrate.loop_batch.shape_stamp_superseded
        new = {"schema": "t.json", "schema_sha256": "1" * 64}
        same = dict(new)
        other = {"schema": "b.json", "schema_sha256": "2" * 64}
        for shape in (hosts.SHAPE_PROVEN, hosts.SHAPE_UNMEASURED, hosts.SHAPE_REFUTED):
            for prior_identity in ({}, same, other, {"schema": "t.json"}):
                prior = dict(prior_identity, shape=shape, shape_detail="d")
                with self.subTest(shape=shape, prior=prior_identity):
                    expected = (shape != hosts.SHAPE_REFUTED
                                and prior_identity != same)
                    self.assertEqual(expected, superseded(prior, new))
                    for none in (None, {}, {"schema": "t.json"}, {"schema_sha256": "1" * 64}):
                        self.assertFalse(superseded(prior, none))
        self.assertFalse(superseded(None, new))
        self.assertFalse(superseded("proven", new))
        # The predicate as the recorder applies it: a refuted stamp stays refuted.
        d, _run_dir, _cell = self._codex_run()
        self._stamp_shape(d, shape=hosts.SHAPE_REFUTED, shape_detail="refused")
        run_manifest.record_artifact_stamp(
            d, run_manifest.load_manifest(d), run_manifest.OUTPUT_SCHEMA_SHAPE,
            replace_if=lambda old: superseded(old, new), shape=hosts.SHAPE_PROVEN, **new)
        self.assertEqual(hosts.SHAPE_REFUTED, self._shape_stamp(d)[hosts.SHAPE])
        self.assertNotIn("schema", self._shape_stamp(d))

    def test_a_missing_targeted_file_leaves_the_base_proof_alone(self):
        # G3 SCHEMA-PROBE-MISSING-FALLBACK, under T1: the ordinary cell is proven by the base
        # projection as ever; the targeted cell's file is not published, so it is snapshotted
        # by nothing, proven by nothing, and launches without the flag.
        d, run_dir, cell = self._codex_run()
        targeted = self._targeted_cell(run_dir)
        with mock.patch.object(persist, "TARGETED_REVIEW_GENERATION_SCHEMA",
                               "absent-targeted-generation-schema.json"):
            targeted["output_schema"] = persist.generation_schema(
                {"out_file": "findings-app-SEC.json", "targeted_review": ["src/a.c"]})
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                runner, verdict = self._prove(d, run_dir, cell, targeted)
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])
        self.assertEqual(1, len(runner.probe_launches()))
        self.assertNotIn("targeted_review", runner.probe_launches()[0]["prompt"])
        self.assertEqual("review-cell-generation-schema.json", self._shape_stamp(d)["schema"])
        self.assertIsNone(self._shape_stamp(d, targeted=True))
        self.assertNotIn("output_schema", targeted)
        self.assertIn("could not be snapshotted", err.getvalue())

    def test_claude_proves_the_published_review_schema_not_the_toy_schema(self):
        # #3394: Claude production entries carry the broad receipt schema inline. Proving the
        # toy {ok} schema says nothing about whether a CLI still accepts the finding `oneOf` that
        # every returning review cell will put on its real argv.
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        run_manifest.write_manifest(
            d, {"run_id": "r" * 8, "host": "claude", "created": "2026-11-03"})
        run_dir = os.path.join(d, ".panopticon", "runs", "t")
        os.makedirs(run_dir)
        flags = {hosts.OUTPUT_SCHEMA: {
            "flag": "--json-schema", "advertised": True, "detail": "fixture"}}
        runio._write_json(os.path.join(run_dir, runio.HOST_CAPABILITIES),
                          {hosts.CLI_FLAGS: flags})
        cell = {
            "id": "review-app-COD", "delivery": "return_json",
            "agent": "panopticon-domain-panel", "model": "claude-sonnet-5",
            "enforced": True, "scope": {"files": [], "dirs": [], "reads": []},
            "prompt": "p", "out_file": os.path.join(run_dir, "findings-app-COD.json"),
        }
        cell["output_schema"] = persist.role_schema(cell)
        runner = self.Schemed(host="claude")

        verdict = orchestrate.loop_batch.prove_output_schema_shape(
            run_dir, "claude", runner, [cell], lambda entry: {}, d)

        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])
        probe = runner.probe_launches()[0]
        self.assertEqual(cell["output_schema"], probe["output_schema"])
        with open(probe["output_schema"], encoding="utf-8") as stream:
            schema = json.load(stream)
        self.assertIn("oneOf", schema["properties"]["findings"]["items"])
        self.assertIn('"findings"', probe["prompt"])
        self.assertEqual(shape_probe.PRODUCTION_PROBE_PROMPT, probe["prompt"])   # #3954: unchanged
        _assert_the_probe_answer_fits(self, probe)

    def test_claude_production_schema_refusal_strips_every_entry_in_this_batch(self):
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        run_manifest.write_manifest(
            d, {"run_id": "r" * 8, "host": "claude", "created": "2026-11-03"})
        run_dir = os.path.join(d, ".panopticon", "runs", "t")
        os.makedirs(run_dir)
        flags = {hosts.OUTPUT_SCHEMA: {
            "flag": "--json-schema", "advertised": True, "detail": "fixture"}}
        runio._write_json(os.path.join(run_dir, runio.HOST_CAPABILITIES),
                          {hosts.CLI_FLAGS: flags})
        cells = []
        for domain in ("COD", "SEC"):
            cell = {
                "id": "review-app-%s" % domain, "delivery": "return_json",
                "agent": "panopticon-domain-panel", "model": "claude-sonnet-5",
                "enforced": True, "scope": {"files": [], "dirs": [], "reads": []},
                "prompt": "p",
                "out_file": os.path.join(run_dir, "findings-app-%s.json" % domain),
            }
            cell["output_schema"] = persist.role_schema(cell)
            cells.append(cell)
        production_schema = cells[0]["output_schema"]
        runner = self.Schemed(verdict="refuse", host="claude")

        verdict = orchestrate.loop_batch.prove_output_schema_shape(
            run_dir, "claude", runner, cells, lambda entry: {}, d)

        self.assertEqual(hosts.SHAPE_REFUTED, verdict[hosts.SHAPE])
        # #3958: the probe launched a private snapshot of exactly that file's bytes.
        launched = runner.probe_launches()[0]["output_schema"]
        self.assertEqual(launched, runners_schema.admitted_snapshot(launched))
        self.assertEqual(self._bytes(production_schema), self._bytes(launched))
        self.assertTrue(all("output_schema" not in cell for cell in cells))

    def test_codex_production_projection_refusal_strips_this_batch(self):
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        run_manifest.write_manifest(
            d, {"run_id": "r" * 8, "host": "codex", "created": "2026-10-30"})
        run_dir = os.path.join(d, ".panopticon", "runs", "t")
        os.makedirs(run_dir)
        flags = {hosts.OUTPUT_SCHEMA: {
            "flag": "--output-schema", "advertised": True, "detail": "fixture"}}
        runio._write_json(os.path.join(run_dir, runio.HOST_CAPABILITIES),
                          {hosts.CLI_FLAGS: flags})
        cell = {
            "id": "review-app-COD", "delivery": "return_json",
            "agent": "panopticon-domain-panel", "model": "gpt-5", "enforced": True,
            "scope": {"files": [], "dirs": [], "reads": []}, "prompt": "p",
            "output_schema": persist.generation_schema({
                "out_file": os.path.join(run_dir, "findings-app-COD.json")}),
        }
        runner = self.Schemed(verdict="refuse", host="codex")
        verdict = orchestrate.loop_batch.prove_output_schema_shape(
            run_dir, "codex", runner, [cell], lambda entry: {}, d)
        self.assertEqual(hosts.SHAPE_REFUTED, verdict[hosts.SHAPE])
        self.assertNotIn("output_schema", cell)

    def test_a_refutation_strips_the_flag_off_this_very_batch(self):
        # The point of proving it before the first `iter_batch` rather than
        # after: the cells this batch is about to launch must not carry an
        # argv the CLI has just refused.
        d, floor = self._repo()
        runner = self.Schemed(verdict="refuse")
        status, err = self._run(d, floor, runner)
        self.assertEqual("complete", status["status"], status)
        self.assertEqual(hosts.SHAPE_REFUTED, self._fact(d)[hosts.SHAPE])
        self.assertEqual([], [c for c in runner.cells() if c.get("output_schema")],
                         "a cell launched with the flag the CLI had just refused")
        self.assertIn("REFUSED it on one probe launch", err)
        self.assertEqual(1, err.count("REFUSED it on one probe launch"))

    def test_a_refuted_run_writes_no_schema_into_later_requests(self):
        d, floor = self._repo()
        runner = self.Schemed(verdict="refuse")
        self._run(d, floor, runner)
        # every later checkpoint regenerated its request through
        # `_materialize_prompts`, which consults the recorded shape
        self.assertEqual([], [c for c in runner.cells() if c.get("output_schema")])
        self.assertEqual(1, len(runner.probe_launches()), "it probed more than once")

    def test_a_proven_run_keeps_stamping(self):
        d, floor = self._repo()
        runner = self.Schemed()
        self._run(d, floor, runner)
        self.assertTrue([c for c in runner.cells() if c.get("output_schema")],
                        "a proven shape stopped the driver stamping")

    def test_it_never_probes_twice_not_even_across_a_resume(self):
        d, floor = self._repo()
        first = self.Schemed()
        self._run(d, floor, first)
        self.assertEqual(1, len(first.probe_launches()))
        again = self.Schemed()
        self._run(d, floor, again, seed=False)
        self.assertEqual([], again.probe_launches(), "a resume re-spent the probe launch")

    def test_a_flag_that_is_not_advertised_is_never_probed(self):
        d, floor = self._repo(cli_flags={hosts.OUTPUT_SCHEMA: {
            "flag": "--json-schema", "advertised": False, "detail": "does not advertise"}})
        runner = self.Schemed()
        self._run(d, floor, runner)
        self.assertEqual([], runner.probe_launches())
        self.assertNotIn(hosts.SHAPE, self._fact(d))

    def test_a_host_that_was_never_interrogated_is_never_probed(self):
        d, floor = self._repo(cli_flags={})
        runner = self.Schemed()
        self._run(d, floor, runner)
        self.assertEqual([], runner.probe_launches())
        self.assertEqual({}, runio._load_json(
            runio._pano(d, runio.HOST_CAPABILITIES))[hosts.CLI_FLAGS])

    def test_a_family_with_no_flag_is_never_probed(self):
        d, floor = self._repo()
        runner = FakeRunner()                       # OUTPUT_SCHEMA_FLAG is ()
        self._run(d, floor, runner)
        self.assertNotIn(hosts.SHAPE, self._fact(d))

    def test_the_proof_decides_from_the_stamp_never_the_file(self):
        # #3280 S4, at the prover itself: a run of ours mid-flight whose file
        # says `proven` (a replaced artifact) and whose manifest holds no stamp
        # still owes, spends and STAMPS its one launch; once stamped, a file
        # that says nothing does not re-open it.
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        run_manifest.write_manifest(d, {"run_id": "r" * 8, "host": "claude", "created": "2026-10-24"})
        run_dir = os.path.join(d, ".panopticon", "runs", "t")
        os.makedirs(run_dir)
        planted = copy.deepcopy(self.ADVERTISED)
        planted[hosts.OUTPUT_SCHEMA].update({hosts.SHAPE: hosts.SHAPE_PROVEN, hosts.SHAPE_DETAIL: "planted"})
        runio._write_json(os.path.join(run_dir, runio.HOST_CAPABILITIES), {hosts.CLI_FLAGS: planted})
        cell = {"id": "review-app-SEC", "delivery": "return_json", "agent": "panopticon-reviewer",
                "output_schema": os.path.join(run_dir, "x.schema.json"), "prompt": "p"}
        runner = self.Schemed()
        verdict = orchestrate.loop_batch.prove_output_schema_shape(
            run_dir, "claude", runner, [dict(cell)], lambda entry: {}, d)
        self.assertEqual(1, len(runner.probe_launches()))
        self.assertEqual(hosts.SHAPE_PROVEN, verdict[hosts.SHAPE])
        stamp = run_manifest.artifact_stamp(run_manifest.load_manifest(d), run_manifest.OUTPUT_SCHEMA_SHAPE)
        self.assertEqual(verdict[hosts.SHAPE], stamp[hosts.SHAPE])
        runio._write_json(os.path.join(run_dir, runio.HOST_CAPABILITIES),
                          {hosts.CLI_FLAGS: copy.deepcopy(self.ADVERTISED)})
        again = self.Schemed()
        self.assertIsNone(orchestrate.loop_batch.prove_output_schema_shape(
            run_dir, "claude", again, [dict(cell)], lambda entry: {}, d))
        self.assertEqual([], again.probe_launches())

    def test_a_fresh_run_proves_once_and_stamps_whatever_the_flat_file_said(self):
        # #3280 S4: the run's verdict is the manifest stamp; the file only shows it.
        for planted in (hosts.SHAPE_PROVEN, hosts.SHAPE_REFUTED):
            with self.subTest(planted=planted):
                d, floor = self._repo()
                flags = copy.deepcopy(self.ADVERTISED)
                flags[hosts.OUTPUT_SCHEMA].update({hosts.SHAPE: planted, hosts.SHAPE_DETAIL: "planted"})
                write_host_evidence(d, self.POSTURE, cli_flags=flags)
                runner = self.Schemed()
                self._run(d, floor, runner)
                self.assertEqual(1, len(runner.probe_launches()))
                self.assertTrue([c for c in runner.cells() if c.get("output_schema")])
                stamp = run_manifest.artifact_stamp(run_manifest.load_manifest(d),
                                                    run_manifest.OUTPUT_SCHEMA_SHAPE)
                self.assertEqual(hosts.SHAPE_PROVEN, stamp[hosts.SHAPE])

    def test_a_batch_with_no_schema_carrying_entry_is_never_probed(self):
        # A checkpoint of self-writing cells has no binding to clone and no
        # flag to measure; it waits for one that does.
        d, floor = self._repo()
        runner = self.Schemed()
        real = orchestrate.loop_batch.prove_output_schema_shape
        seen = []

        def spy(run_dir, host, runner_, pending, env_for, *rest):
            for entry in pending:
                entry.pop("output_schema", None)     # self-writing batch
            seen.append(len(pending))
            return real(run_dir, host, runner_, pending, env_for, *rest)

        with mock.patch.object(orchestrate.loop_batch, "prove_output_schema_shape", spy):
            self._run(d, floor, runner)
        self.assertTrue(seen)
        self.assertEqual([], runner.probe_launches())
        self.assertNotIn(hosts.SHAPE, self._fact(d))

    def test_a_structural_launch_refusal_is_unmeasured_not_an_exception(self):
        # tests/conftest.py swaps every family's DEFAULT_RUNNER for a
        # LaunchRefused. Reaching it must cost one `unmeasured` verdict, never
        # a run that ends `error`.
        d, floor = self._repo()
        runner = self.Schemed(verdict="refused-launch")
        status, _err = self._run(d, floor, runner)
        self.assertEqual("complete", status["status"], status)
        self.assertEqual(hosts.SHAPE_UNMEASURED, self._fact(d)[hosts.SHAPE])
        self.assertTrue([c for c in runner.cells() if c.get("output_schema")],
                        "an unmeasured shape must change no stamping")

    def test_session_mode_never_probes(self):
        d, floor = self._repo()
        runner = self.Schemed()
        with mock.patch.object(orchestrate.loop_batch, "prove_output_schema_shape") as probe:
            self._run(d, floor, runner, "--mode", "session",
                      "--session-dir", self._session_root(d))
        self.assertEqual(0, probe.call_count)


# #3185: verify now caps its own dispatches at 3, which would end these runs before the loop's
# per-entry cap they are about; lift the phase budget so the LOOP's mechanism is what stops them.
@mock.patch.object(verify, "_MAX_VERIFY_ATTEMPTS", 1000)
class TestTheLaunchBackoff(LoopCase):
    """#2506: the automatic loop waits before re-launching an entry whose last
    launch failed.

    `skill/docs/guide/driver-run-loop.md` bounds a failed launch by a per-entry
    cap of 3, and only a host-CLASS failure pauses the run. Nothing slept
    between iterations, so a transient hiccup nobody recognised -- a reset
    connection, a CLI that lost a socket -- burned an entry's three launches
    inside a second or two and parked a cell that would have answered.
    """

    ENTRY = "verify-app-SEC-primary"

    class Flaky(FakeRunner):
        """`FAILURES` launches of `ENTRY` fail transiently, then it answers."""

        FAILURES = 2
        ENTRY = "verify-app-SEC-primary"

        def run_entry(self, entry, env):
            if (entry["id"] != self.ENTRY
                    or self.launched.count(self.ENTRY) >= self.FAILURES):
                return super().run_entry(entry, env)
            self.launched.append(entry["id"])
            return base.RunResult.failed(entry["id"], "connection reset by peer")

    def _loop(self, d, floor, runner):
        """The loop with both backoff seams injected into the real method --
        the schedule under test is the shipped one; only the sleeping and the
        jitter are the test's."""
        slept, real = [], outage.FailureTally.pause_before_launch

        def recording(tally, mode, pending, sleep=None, jitter=None):
            return real(tally, mode, pending, sleep=slept.append,
                        jitter=lambda low, high: 0.0)

        with mock.patch.object(outage.FailureTally, "pause_before_launch", recording):
            return self._run_loop(d, floor, runner), slept

    def test_a_flaky_entry_gets_the_backoff_and_its_third_launch_lands(self):
        d, floor = self._repo()
        runner = self.Flaky()
        status, slept = self._loop(d, floor, runner)
        self.assertEqual("complete", status["status"], status)
        self.assertEqual([2.0, 4.0], slept)
        self.assertEqual(3, runner.launched.count(self.ENTRY))

    def test_the_cap_still_parks_a_stuck_entry_and_never_sleeps_again(self):
        # The schedule may not buy a fourth launch, and the parked iteration
        # may not sleep for it: `exhausted` is read before anything is armed.
        d, floor = self._repo()
        runner = self.Flaky()
        runner.FAILURES = 99
        status, slept = self._loop(d, floor, runner)
        self.assertEqual("error", status["status"], status)
        self.assertIn("3 consecutive launches", status["message"])
        self.assertEqual([2.0, 4.0], slept)
        self.assertEqual(orchestrate.MAX_ENTRY_FAILURES,
                         runner.launched.count(self.ENTRY))


class TestAReviewRoundWithNothingToShow(LoopCase):
    """#3220: three ways one review round already says the next is wasted.

    Every self-writing cell DENIED its own out_file (M1): the loop stops after
    the first attempt instead of paying for `MAX_CELL_ATTEMPTS` identical
    rounds. Every cell exhausted (M2): the run is still `complete`, but carries
    `review_axis_empty` and exits 1. And the report of such a run (M3) reads
    health, grade and risk as unknown rather than 100 / S / LOW.
    """

    FLOOR = ("SEC", "COD", "ARC", "TST", "QAL", "AGT", "DAT", "OPS", "ACC", "LNG")
    WIDTH = 2

    class Denied(FakeRunner):
        """Each review launch returns ok with one Write denial row; `path_of`
        picks the path the row names, `lands` the cells that write first."""

        def __init__(self, path_of=None, lands=()):
            super().__init__()
            self.path_of, self.lands = path_of or self._own_file, lands

        @staticmethod
        def _own_file(entry):
            return entry["out_file"]

        def run_entry(self, entry, env):
            eid = entry["id"]
            if not eid.startswith("review-"):
                return super().run_entry(entry, env)
            if eid in self.lands:
                super().run_entry(entry, env)            # writes the cell, then is denied too
            else:
                self.launched.append(eid)
            return base.RunResult(
                entry_id=eid, ok=True, text="DONE", usage={}, cost_usd=0.0,
                model="claude-sonnet-5", session_id="s-" + eid, error=None,
                denials=[{"tool_name": "Write", "tool_use_id": "t1",
                          "tool_input": {"file_path": self.path_of(entry), "content": "{}"}}])

    class Lands(FakeRunner):
        """Every review cell fails on its own account except the ones in `lands`."""

        def __init__(self, lands=()):
            super().__init__()
            self.lands = lands

        def run_entry(self, entry, env):
            eid = entry["id"]
            if not eid.startswith("review-") or eid in self.lands:
                return super().run_entry(entry, env)
            self.launched.append(eid)
            return base.RunResult.failed(eid, "the panel wrote nothing: " + eid)

    def _run(self, d, floor, runner, gate="high"):
        """`gate` is the `--fail-on` value, or None for no flag at all."""
        argv = ["loop", d, "--no-tools", "--concurrency", str(self.WIDTH)]
        args = driver.build_parser().parse_args(argv + (["--fail-on", gate] if gate else []))
        with contextlib.ExitStack() as es:
            es.enter_context(mock.patch.object(
                orchestrate, "_after_first_run",
                side_effect=lambda rr: self._seed_coverage(rr, floor)))
            es.enter_context(mock.patch("scripts.runners.base.runner_for", return_value=runner))
            es.enter_context(contextlib.redirect_stdout(io.StringIO()))
            es.enter_context(contextlib.redirect_stderr(io.StringIO()))
            status = orchestrate.loop(args)
        return status, engine.emit_status(status, stream=io.StringIO())

    def _reviews(self, runner):
        return [x for x in runner.launched if x.startswith("review-")]

    def _summary(self, d):
        with open(runio._report_out(d), encoding="utf-8") as fh:
            return json.load(fh)["summary"]

    # M1 ------------------------------------------------------------------

    def test_a_batch_denied_every_own_write_stops_after_one_attempt(self):
        d, floor = self._repo(floor=self.FLOOR)
        runner = self.Denied()
        status, rc = self._run(d, floor, runner)
        self.assertEqual(("error", 1), (status["status"], rc), status)
        reviews = self._reviews(runner)
        self.assertEqual(sorted("review-app-%s" % x for x in self.FLOOR), sorted(reviews))
        self.assertIn("every self-writing entry of this batch (%d) was DENIED" % len(self.FLOOR),
                      status["message"])
        first = [e for e in reviews if e in status["message"]]
        self.assertEqual(1, len(first), status["message"])
        self.assertIn("at %s" % os.path.join(d, ".panopticon"), status["message"])
        self.assertIn("findings-app-%s.json;" % first[0][len("review-app-"):], status["message"])
        attempts = runio._load_json(runio._pano(d, "cell-attempts.json")) or {}
        self.assertEqual({"app/%s" % x: 1 for x in self.FLOOR}, attempts)

    def test_one_cell_that_landed_is_not_a_fully_denied_batch(self):
        # Round one is not fully denied (SEC wrote its file before its own
        # denial row), so the loop re-dispatches; round two holds only the nine
        # that were denied, and THAT batch stops.
        d, floor = self._repo(floor=self.FLOOR)
        runner = self.Denied(lands=("review-app-SEC",))
        status, _rc = self._run(d, floor, runner)
        self.assertEqual("error", status["status"], status)
        self.assertIn("entry of this batch (%d) was DENIED" % (len(self.FLOOR) - 1),
                      status["message"])
        self.assertEqual(2 * len(self.FLOOR) - 1, len(self._reviews(runner)))
        self.assertEqual(1, self._reviews(runner).count("review-app-SEC"))

    def test_a_denial_naming_only_a_peer_is_not_the_cells_own(self):
        d, floor = self._repo(floor=self.FLOOR)
        runner = self.Denied(path_of=lambda e: e["out_file"].replace(".json", "-peer.json"))
        status, _rc = self._run(d, floor, runner)
        self.assertNotIn("DENIED", status.get("message", ""), status)
        self.assertEqual(3 * len(self.FLOOR), len(self._reviews(runner)))

    def test_a_relative_denial_path_is_not_read_against_our_cwd(self):
        d, floor = self._repo(floor=self.FLOOR)
        runner = self.Denied(path_of=lambda e: os.path.relpath(e["out_file"]))
        status, _rc = self._run(d, floor, runner)
        self.assertNotIn("DENIED", status.get("message", ""), status)
        self.assertEqual(3 * len(self.FLOOR), len(self._reviews(runner)))

    def test_return_persist_entries_are_not_self_writing(self):
        import scripts.phases.denials as denials       # here: the module is #3220's
        entry = {"id": "x", "out_file": "/tmp/x.json", "delivery": "return_json"}
        result = base.RunResult(entry_id="x", ok=True, text="", usage={}, cost_usd=0.0,
                                model=None, session_id=None, error=None,
                                denials=[{"tool_input": {"file_path": "/tmp/x.json"}}])
        self.assertFalse(denials.own_write_denied(entry, result))
        self.assertIsNone(denials.every_own_write_denied([(entry, result)]))
        self.assertIsNone(denials.every_own_write_denied([]))
        no_file = {"id": "y"}                    # nothing to write: not self-writing
        self.assertIsNone(denials.every_own_write_denied([(no_file, result)]))

    def test_a_denial_reaches_the_cells_own_file_through_a_link(self):
        import scripts.phases.denials as denials
        real = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(real, ignore_errors=True))
        link = real + "-link"
        os.symlink(real, link)
        self.addCleanup(os.unlink, link)
        for out_dir, row_dir in ((link, real), (real, link)):
            with self.subTest(out_file_under=out_dir, row_under=row_dir):
                entry = {"id": "review-app-SEC", "out_file": os.path.join(out_dir, "f.json")}
                result = base.RunResult(
                    entry_id="review-app-SEC", ok=True, text="", usage={}, cost_usd=0.0,
                    model=None, session_id=None, error=None,
                    denials=[{"tool_input": {"file_path": os.path.join(row_dir, "f.json")}}])
                self.assertTrue(denials.own_write_denied(entry, result))

    # M2 ------------------------------------------------------------------

    def test_every_cell_exhausted_is_complete_but_exits_non_zero(self):
        d, floor = self._repo(floor=self.FLOOR)
        status, rc = self._run(d, floor, self.Lands())
        self.assertEqual(("complete", 1), (status["status"], rc), status)
        self.assertIs(True, status["review_axis_empty"])
        self.assertEqual(len(self.FLOOR), status["cells_exhausted"])
        self.assertTrue(status["message"].endswith(review.AXIS_EMPTY_CLAUSE), status["message"])

    def test_one_answered_cell_keeps_the_partial_exit_unchanged(self):
        d, floor = self._repo(floor=self.FLOOR)
        status, rc = self._run(d, floor, self.Lands(lands=("review-app-SEC",)))
        self.assertEqual(("complete", 0), (status["status"], rc), status)
        self.assertNotIn("review_axis_empty", status)
        self.assertEqual(len(self.FLOOR) - 1, status["cells_exhausted"])
        summary = self._summary(d)
        self.assertIsNotNone(summary["health"]["score"])
        self.assertEqual("HIGH", summary["risk_level"])        # FakeRunner's one finding
        self.assertIsNotNone(summary["provisional_grade"])

    def test_emit_status_reads_the_flag_and_nothing_else(self):
        self.assertEqual(0, engine.emit_status({"status": "complete"}, stream=io.StringIO()))
        self.assertEqual(1, engine.emit_status({"status": "complete", "review_axis_empty": True},
                                               stream=io.StringIO()))

    # M3 ------------------------------------------------------------------

    def _assert_unknown(self, d, gate):
        summary = self._summary(d)
        self.assertEqual((None, None, None, None),
                         (summary["health"]["score"], summary["overall_grade"],
                          summary["provisional_grade"], summary["risk_level"]), summary)
        self.assertTrue(summary["coverage_note"].startswith(coverage_io.REVIEW_MATRIX_MISSING_NOTE),
                        summary["coverage_note"])
        self.assertEqual(gate, summary["gate"])
        report = json.load(open(runio._report_out(d), encoding="utf-8"))
        self.assertIn("Risk: unknown", html_report._render_header(report))
        self.assertIn("Risk: unknown", html_report._render_compare_summary("A", report))
        self.assertIn("**Risk:** unknown", render_mod.render_summary(report))

    def test_a_report_with_no_review_cell_answered_reads_unknown_under_the_gate(self):
        d, floor = self._repo(floor=self.FLOOR)
        self._run(d, floor, self.Lands())
        self._assert_unknown(d, "INCONCLUSIVE")       # the gated path, pinned not changed

    def test_a_report_with_no_review_cell_answered_reads_unknown_with_the_gate_off(self):
        # #3673: OFF is the operator's `--fail-on off` now, never the absence of a flag.
        d, floor = self._repo(floor=self.FLOOR)
        self._run(d, floor, self.Lands(), gate="off")
        self._assert_unknown(d, "OFF")

    def test_a_report_with_no_review_cell_answered_and_no_flag_is_gated_by_default(self):
        # #3673: this run used to end OFF. With no `--fail-on` the gate is CRITICAL, so an
        # empty review axis reads INCONCLUSIVE exactly as it does under an explicit flag.
        d, floor = self._repo(floor=self.FLOOR)
        self._run(d, floor, self.Lands(), gate=None)
        self._assert_unknown(d, "INCONCLUSIVE")
        self.assertEqual("CRITICAL", self._summary(d)["gate_severities"]["fail_on"])

