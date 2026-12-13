import json
import threading
import unittest
from copy import deepcopy
from pathlib import Path

from admission import AdmissionHost, PortError, decide, format_instant, parse_instant
from repository import REPOSITORY_WIRE_CONTRACT, REPOSITORY_WIRE_VERSION, Repository

FIXTURE = json.loads((Path(__file__).resolve().parent / "../../abi/testdata/admission-candidate/cases.json").read_text())
# Cases name their states; each distinct state is stored once.
for case in FIXTURE["cases"]:
    case["before"], case["after"] = FIXTURE["states"][case["before"]], FIXTURE["states"][case["after"]]
VERSION = FIXTURE["candidate_version"]
CASES = {case["name"]: case for case in FIXTURE["cases"]}


# Only decisions that use time read the clock; reads and the refresh CAS never do.
TIMED = {"repository.allocate_admission", "repository.update_admission_status", "repository.add_admitted"}
GO_ZERO = -62135596800 * 10**9


def clock_of(case):
    return lambda: None if case["clock"] is None else parse_instant(case["clock"])


def request_text(case):
    return case["request_text"] if "request_text" in case else json.dumps(case["request"])


def without_message(response):
    return {"error": {"codes": response["error"]["codes"]}} if "error" in response else response


class FixtureTest(unittest.TestCase):
    def test_cases(self):
        for case in FIXTURE["cases"]:
            with self.subTest(case["name"]):
                reads, clock = [], clock_of(case)
                host = AdmissionHost(case["before"], VERSION, lambda: reads.append(1) or clock())
                response = without_message(json.loads(host.handle(case["method"], request_text(case))))
                self.assertEqual(response, case["response"])
                self.assertEqual(host.state, case["after"], "a refusal or read leaves the state unchanged")
                self.assertLessEqual(len(reads), 1 if case["method"] in TIMED and case.get("refusal") != "request" else 0)

    def test_operations_without_time_succeed_while_the_clock_fails(self):
        def failing():
            raise RuntimeError("clock failed")
        for case in FIXTURE["cases"]:
            if case["method"] in TIMED:
                continue
            with self.subTest(case["name"]):
                host = AdmissionHost(case["before"], VERSION, failing)
                self.assertEqual(without_message(json.loads(host.handle(case["method"], request_text(case)))), case["response"])
                self.assertEqual(host.state, case["after"])

    def test_timed_decisions_treat_go_zero_time_as_unobservable(self):
        for case in FIXTURE["cases"]:
            if case["method"] not in TIMED or "output" not in case["response"]:
                continue
            with self.subTest(case["name"]):
                reads = []
                host = AdmissionHost(case["before"], VERSION, lambda: reads.append(1) or GO_ZERO)
                self.assertEqual(without_message(json.loads(host.handle(case["method"], request_text(case)))), {"error": {"codes": ["unavailable"]}})
                self.assertEqual(len(reads), 1)
                self.assertEqual(host.state, case["before"])

    def test_uint64_and_nanoseconds_stay_exact(self):
        case = CASES["allocate initial creates the admission at the last sequence but one"]
        host = AdmissionHost(case["before"], VERSION, clock_of(case))
        text = host.handle(case["method"], request_text(case))
        self.assertIn('"generation":18446744073709551615', text)
        self.assertIn('"id":"a/18446744073709551614"', text)
        self.assertIn('"deadline":"2026-12-07T15:00:00.12345679Z"', text)
        self.assertEqual(next(iter(host.state["reservations"].values()))["version"], 18446744073709550616)
        for instant in ["0001-01-01T00:00:00Z", "9999-12-31T23:59:59.999999999Z", "1969-12-31T23:59:59.000000001Z", "2026-12-07T14:00:00.1Z"]:
            self.assertEqual(format_instant(parse_instant(instant)), instant)
        for instant in ["2026-02-30T00:00:00Z", "2026-12-07T14:00:00.10Z", "2026-12-07T14:00:00+00:00", "0000-01-01T00:00:00Z"]:
            with self.assertRaises(PortError):
                parse_instant(instant)


class DecisionTest(unittest.TestCase):
    def test_decide_separates_output_from_next_state(self):
        case = CASES["admit commits expiry at the deadline"]
        before = deepcopy(case["before"])
        output, state = decide(case["method"], before, json.loads(request_text(case))["input"], {}, clock_of(case))
        self.assertEqual(before, case["before"])
        self.assertEqual(output["result"]["status"], "expired")
        self.assertEqual(state, case["after"])
        refused = CASES["stale writer generation is refused"]
        with self.assertRaises(PortError):
            decide(refused["method"], before, json.loads(request_text(refused))["input"], {}, clock_of(refused))
        self.assertEqual(before, case["before"])

    def test_concurrent_adds_for_one_issuance_commit_once_under_the_lock(self):
        case = CASES["add activates the reserved grant"]
        host = AdmissionHost(case["before"], VERSION, clock_of(case))
        other = json.loads(request_text(case))
        other["input"]["records"][0]["raw"] = "AP4="
        texts = [request_text(case), json.dumps(other)] * 4
        results, barrier = [], threading.Barrier(len(texts))

        def call(text):
            barrier.wait()
            results.append(json.loads(host.handle(case["method"], text)))
        threads = [threading.Thread(target=call, args=(text,)) for text in texts]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        outcomes = sorted(r["output"]["outcome"] if "output" in r else r["error"]["codes"][0] for r in results)
        self.assertEqual(outcomes.count("committed"), 1)
        self.assertEqual(len(host.state["records"]), 1)
        self.assertEqual(outcomes.count("committed") + outcomes.count("replayed") + outcomes.count("conflict"), len(texts))

    def test_cancelled_call_refuses_before_it_decides(self):
        case = CASES["add activates the reserved grant"]
        host = AdmissionHost(case["before"], VERSION, clock_of(case))
        response = json.loads(host.handle(case["method"], request_text(case), cancelled=lambda: True))
        self.assertEqual(response["error"]["codes"], ["call_cancelled"])
        self.assertEqual(host.state, case["before"])


class OrdinaryHostTest(unittest.TestCase):
    def test_shipped_repository_advertises_its_own_revision_and_refuses_candidate_calls(self):
        self.assertNotEqual(VERSION, REPOSITORY_WIRE_VERSION, "the candidate format is distinct from the ordinary format")
        repository = Repository()
        self.assertEqual(repository.output("capabilities", {"repository_version": REPOSITORY_WIRE_VERSION, "input": {}}), {
            "contract": REPOSITORY_WIRE_CONTRACT, "repository_version": REPOSITORY_WIRE_VERSION,
        })
        for case in FIXTURE["cases"]:
            if "request" not in case:
                continue
            method = case["method"].removeprefix("repository.")
            for version in [case["request"]["repository_version"], REPOSITORY_WIRE_VERSION]:
                with self.subTest(case["name"], version=version), self.assertRaises(PortError) as refused:
                    repository.output(method, {**case["request"], "repository_version": version})
                self.assertIn(refused.exception.code, ["schema", "unsupported", "malformed"])

    def test_candidate_host_refuses_the_ordinary_revision(self):
        case = CASES["admit reports an active admission"]
        host = AdmissionHost(case["before"], VERSION, clock_of(case))
        request = {**json.loads(request_text(case)), "repository_version": REPOSITORY_WIRE_VERSION}
        self.assertEqual(json.loads(host.handle(case["method"], json.dumps(request)))["error"]["codes"], ["schema"])
        self.assertEqual(host.state, case["before"])

    def test_candidate_host_refuses_an_ordinary_method(self):
        case = FIXTURE["cases"][0]
        host = AdmissionHost(case["before"], VERSION, clock_of(case))
        response = json.loads(host.handle("repository.add", json.dumps({"repository_version": VERSION, "input": {}})))
        self.assertEqual(response["error"]["codes"], ["unsupported"])


class StandaloneWriterTest(unittest.TestCase):
    def test_delayed_ordinary_add_uses_the_captured_writer(self):
        from unittest.mock import patch

        import repository as module

        repo = Repository()
        request = {"repository_version": REPOSITORY_WIRE_VERSION, "input": {
            "records": CASES["add activates the reserved grant"]["request"]["input"]["records"],
            "issuance_id": "", "grant": {"id": "", "key_id": "", "expect": 0,
                                          "value": None, "reference_only": False, "join_version": 0},
        }}
        list_request = {"repository_version": REPOSITORY_WIRE_VERSION, "input": {}}
        validated, resume = threading.Event(), threading.Event()
        original = module.validate_record
        errors = []

        def pause(record):
            original(record)
            validated.set()
            if not resume.wait(5):
                raise TimeoutError("writer validation wait did not end")

        def delayed():
            try:
                repo.output("add", request)
            except Exception as error:
                errors.append(error)

        with patch.object(module, "validate_record", pause):
            thread = threading.Thread(target=delayed)
            thread.start()
            try:
                self.assertTrue(validated.wait(5))
                trusted = repo.seal_next_writer()
                with self.assertRaises(PortError):
                    repo.activate_writer(("wrong", trusted[1]))
                current = repo.activate_writer(trusted)
            finally:
                resume.set()
                thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual([error.code for error in errors], ["unavailable"])
        self.assertEqual(repo.output("list", list_request), [])
        current("add", request)
        self.assertEqual(len(repo.output("list", list_request)), 1)


if __name__ == "__main__":
    unittest.main()
