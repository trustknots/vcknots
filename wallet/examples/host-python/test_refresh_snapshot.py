"""Protected native Wallet refresh, with the indexed fixture prepared by Go."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import unittest
from urllib.parse import parse_qs

from test_reference import CANDIDATE, Process, RecordingReference, allocate, receive, validate
from repository import PortError


CONFIG = os.environ.get("WALLET_PROTECTED_REFRESH_CONFIG")
LOOKUP = "repository.lookup_grant_members"


@unittest.skipUnless(CONFIG, "run TestHostedProtectedRefresh for the protected fixture")
class ProtectedRefreshTest(unittest.TestCase):
    def test_native_capture_and_refresh(self):
        # Wallet calls run on a worker thread, as in main.py.
        with ThreadPoolExecutor(max_workers=1) as worker:
            worker.submit(self.refresh).result()

    def refresh(self):
        config = json.loads(CONFIG)
        p = Process(CANDIDATE, Path(config["store"]["path"]).parent)
        http = p.host.http

        def refreshable_issuer(url, body):
            status, value = http(url, body)
            if url.endswith("/.well-known/oauth-authorization-server"):
                value = {**value, "grant_types_supported": [*value["grant_types_supported"], "refresh_token"]}
            if url.endswith("/token"):
                form = parse_qs(body.decode())
                token = "initial-refresh"
                if form["grant_type"] == ["refresh_token"]:
                    self.assertEqual(form["refresh_token"], [token])
                    token = "rotated-refresh"
                value = {**value, "refresh_token": token}
            return status, value

        p.host.http = refreshable_issuer
        try:
            method = "reference.open_protected"
            with self.assertRaises(PortError) as refusal:
                p.entry.control(0, method, {**config, "writer_generation": config["writer_generation"] + 1})
            self.assertIn("stale_writer", refusal.exception.codes)
            handle = p.entry.control(0, method, config)["reference"]
            repo = RecordingReference(p.entry, handle, config["repository_version"], validate)
            p.host.repository = repo
            p.open()
            start = datetime.now(timezone.utc)
            initial, = allocate(p, config["namespace"], 1, start)
            flow = receive(p, initial["admission"]["ref"])
            p.binding.call(flow, "flow.request_credentials", {})
            p.binding.call(flow, "release", {})

            [record], = p.call("credentials.list", {})
            record = record["record"]
            dataset = record["dataset"]
            before = repo.call("repository.lookup_grant", {"dataset": dataset})
            self.assertTrue(before["ok"])
            grant = before["grant"]
            p.host.calls.clear()
            issuance, captured = p.call("issuances.begin_refresh", {"dataset": dataset})
            self.assertEqual(dict(p.host.calls), {"repository.capabilities": 1, LOOKUP: 1})
            self.assertEqual(captured["grant"], grant)
            self.assertEqual(captured["datasets"], [{"id": dataset, "issuance": record["issuance"]}])
            p.binding.call(issuance, "release", {})

            p.host.calls.clear()
            refresh, = p.call("oid4vci.begin_refresh", {"dataset": dataset})
            self.assertEqual(next(method for method in p.host.calls if method != "repository.capabilities"), LOOKUP)
            self.assertEqual(p.host.calls[LOOKUP], 1)
            self.assertNotIn("repository.lookup_grant", p.host.calls)
            self.assertNotIn("repository.list", p.host.calls)
            p.binding.call(refresh, "flow.request_credentials", {})
            p.binding.call(refresh, "release", {})
            rotated = repo.call("repository.lookup_grant", {"dataset": dataset})["grant"]
            self.assertEqual(rotated["id"], grant["id"])
            self.assertGreater(rotated["version"], grant["version"])
        finally:
            p.close()
