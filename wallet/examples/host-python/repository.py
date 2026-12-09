from decimal import Decimal
import base64
from copy import deepcopy
import hashlib
import json
import re
from secrets import token_hex
import sys
from threading import Lock
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

REPOSITORY_WIRE_VERSION = 1
REPOSITORY_WIRE_CONTRACT = "vcknots.wallet.repository"
GRANT_KEY_FIELDS = ("key_id", "client_instance_key_id")
OBSERVATIONS = {
    "capabilities", "get", "list", "lookup_grant", "list_pending_key_deletions",
    "lookup_issuance_end", "lookup_key_allocation", "key_allocation_of",
    "key_referenced", "list_key_releases",
}


def grant_key_ids(grant):
    return [grant[field] for field in GRANT_KEY_FIELDS if grant.get(field)]


class _JSONNumber(Decimal):
    def __new__(cls, source):
        value = super().__new__(cls, source)
        value.source = source
        return value

    def __deepcopy__(self, memo):
        return type(self)(self.source)


def _plain_number(source):
    return float(source) if any(c in source for c in ".eE") else int(source)


def parse_json(raw, number=_plain_number):
    """Parse JSON, keeping opaque holder numbers as exact tokens; number converts
    every other number token."""
    def members(pairs):
        result = {}
        for name, value in pairs:
            if name in result:
                raise PortError("malformed", "duplicate JSON member")
            result[name] = value
        return result
    def invalid(value):
        raise PortError("malformed", "nonfinite JSON number")
    value = json.loads(raw, object_pairs_hook=members, parse_float=_JSONNumber, parse_int=_JSONNumber, parse_constant=invalid)
    def numbers(value, holder=False):
        if isinstance(value, _JSONNumber):
            return value if holder else number(value.source)
        if isinstance(value, dict):
            return {name: numbers(item, holder or name == "holder_public") for name, item in value.items()}
        if isinstance(value, list):
            return [numbers(item, holder) for item in value]
        return value
    return numbers(value)


def json_text(value):
    if isinstance(value, _JSONNumber):
        return value.source
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise PortError("malformed", "nonfinite JSON number")
        return str(value)
    if isinstance(value, dict):
        return "{" + ",".join(json.dumps(name, ensure_ascii=True) + ":" + json_text(value[name]) for name in sorted(value)) + "}"
    if isinstance(value, list):
        return "[" + ",".join(json_text(item) for item in value) + "]"
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False)

class PortError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def record_id(record):
    raw = base64.b64decode(record["raw"] if record["raw"] is not None else "", validate=True)
    return base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode()


class Repository:
    def __init__(self):
        self.records = {}
        self.grants = {}
        self.grant_keys = set()
        self.ends = {}
        self.allocations = {}
        # Member facts sit beside the allocation rows, so every allocation
        # answer stays as it was: a retirement fact per member key, never
        # deleted, and the allocations prepared with complete member history.
        self.member_retirements = {}
        self.member_histories = set()
        self.version = 0
        self.lock = Lock()
        self._initial_writer = (token_hex(16), 0)
        self._writer = self._initial_writer
        self._active_writer = True

    def output(self, method, request, cancelled=lambda: False):
        return self._writer_output(self._initial_writer, method, request, cancelled)

    def _check_writer(self, captured):
        if not self._active_writer or self._writer != captured:
            raise PortError("unavailable", "repository writer is stale")

    def seal_next_writer(self, captured=None):
        with self.lock:
            self._check_writer(self._initial_writer if captured is None else captured)
            namespace, generation = self._writer
            if generation == 2**64 - 1:
                raise PortError("unavailable", "repository writer generations exhausted")
            self._writer = (namespace, generation + 1)
            self._active_writer = False
            return self._writer

    def activate_writer(self, trusted):
        with self.lock:
            if self._writer != trusted or self._writer == self._initial_writer:
                raise PortError("unavailable", "repository writer identity mismatch")
            self._active_writer = True
            captured = self._writer
        return lambda method, request, cancelled=lambda: False: self._writer_output(captured, method, request, cancelled)

    def _writer_output(self, captured, method, request, cancelled):
        if type(request.get("repository_version")) is not int or request["repository_version"] != REPOSITORY_WIRE_VERSION:
            raise PortError("schema", f"repository_version {REPOSITORY_WIRE_VERSION} required")
        required(request, ["repository_version", "input"] + (["deadline_ms"] if "deadline_ms" in request else []))
        input = request["input"]
        shapes = {"capabilities": [], "get": ["id"], "list": [], "add": ["records", "grant", "issuance_id"],
                  "put": ["record", "expect"], "delete": ["id", "added_version"], "retire_credential": ["id", "added_version"],
                  "lookup_grant": ["dataset"],
                  "put_grant": ["id", "expect", "expect_datasets", "value"], "delete_grant": ["dataset", "expect"],
                  "list_pending_key_deletions": [], "acknowledge_key_deletion": ["id"], "put_issuance_end": ["record", "mode", "has_cause"],
                  "lookup_issuance_end": ["id"], "acknowledge_issuance_key_deletions": ["id", "holder_keys", "grant_keys"],
                  "begin_key_allocation": ["id", "owner", "spec"], "record_allocated_keys": ["id", "keys"],
                  "abort_key_allocation": ["id", "owner"], "lookup_key_allocation": ["id"], "key_allocation_of": ["key_id"],
                  "key_referenced": ["key_id"], "retire_unallocated_key": ["key_id"], "list_key_releases": [], "acknowledge_key_release": ["id"]}
        if method not in shapes:
            raise PortError("unsupported", "unknown repository method")
        if method == "put_issuance_end" and isinstance(input, dict) and "candidate_grant_keys" in input:
            shapes[method].append("candidate_grant_keys")
        if method == "put_issuance_end" and isinstance(input, dict) and "candidate_key_flow" in input:
            shapes[method].append("candidate_key_flow")
        required(input, shapes[method])
        for field in ["expect", "added_version"]:
            if field in input:
                uint(input[field])
        for field in ["id", "dataset"]:
            if field in input:
                id_value(input[field])
        if method == "add":
            if not isinstance(input["records"], list) or not isinstance(input["issuance_id"], str):
                raise PortError("malformed", "invalid Add input")
            if input["issuance_id"]:
                id_value(input["issuance_id"])
            write = input["grant"]
            fields = ["id", "key_id", "expect", "value", "reference_only", "join_version"]
            if isinstance(write, dict) and "client_instance_key_id" in write:
                fields.append("client_instance_key_id")
            if isinstance(write, dict) and "key_flow" in write:
                fields.append("key_flow")
            required(write, fields, ["value"])
            uint(write["expect"])
            uint(write["join_version"])
            if write["value"] is not None:
                bytes_value(write["value"])
            if type(write["reference_only"]) is not bool or not isinstance(write["id"], str) or any(not isinstance(write.get(field, ""), str) for field in GRANT_KEY_FIELDS):
                raise PortError("malformed", "invalid GrantWrite")
            if input["records"] and (write["value"] is not None or write["reference_only"]):
                id_value(write["id"])
            for key_id in grant_key_ids(write):
                id_value(key_id)
            if "key_flow" in write:
                id_value(write["key_flow"])
                if not grant_key_ids(write):
                    raise PortError("malformed", "key_flow without grant keys")
            if (write["reference_only"] and (not write["expect"] or write["value"] is not None or write["join_version"])) or (not write["reference_only"] and write["value"] is None and (write["id"] or grant_key_ids(write) or write["expect"] or write["join_version"])):
                raise PortError("internal", "invalid GrantWrite")
        if method == "add":
            for record in input["records"]:
                validate_record(record)
        if method == "put":
            validate_record(input["record"])
        if method == "put_issuance_end":
            validate_end_request(input)
        with self.lock:
            if cancelled():
                raise PortError("call_cancelled", "repository call cancelled")
            if method not in OBSERVATIONS:
                self._check_writer(captured)
            for end in self.ends.values():
                validate_end(end)
            self._validate_members()
            return deepcopy(self._output(method, input, cancelled))

    def _grant(self, dataset):
        return next((grant for grant in self.grants.values() if dataset in (grant.get("datasets") or [])), None)

    def _pending_key(self, key):
        return key in self.grant_keys or any(key in end["holder_keys"] for end in self.ends.values())

    def _live_keys(self):
        return {key_id for grant in self.grants.values() for key_id in grant_key_ids(grant)} | {record["bound_key"] for record in self.records.values()}

    def _retire_keys(self, previous):
        facts = {}
        for key in set(filter(None, previous)) - self._live_keys():
            if self._retire_member(key, facts):
                self.grant_keys.add(key)
        self.member_retirements.update(facts)

    def _retire_member(self, key, facts):
        # The one gate for every decision that gives a member of an Adopted
        # allocation pending work: it records the member's pending fact in
        # facts, which the mutation commits, and refuses to queue a member that
        # already has a fact. A key no Adopted allocation records passes.
        if key in self.member_retirements:
            return False
        allocation = self._allocation_of(key)
        if key not in facts and allocation is not None and allocation["state"] == "adopted":
            facts[key] = {"allocation": allocation["id"], "phase": "pending"}
        return True

    def _acknowledge(self, removed):
        # Called before the acknowledgment mutates: each unreferenced Adopted
        # member whose effective work it removes, at least partly, moves to
        # acknowledged. Work queued without a fact gets one.
        live = self._live_keys()
        for key in removed:
            allocation = self._allocation_of(key)
            if allocation is None or allocation["state"] != "adopted" or key in live:
                continue
            self.member_retirements[key] = {"allocation": allocation["id"], "phase": "acknowledged"}

    def _member_eligible(self, allocation, key, use):
        # Decides from the state the write started from and from positive
        # facts only; the Key Store is never asked.
        if allocation["spec"]["use"] != use:
            raise PortError("conflict", "key belongs to an allocation of another use")
        if key in self.member_retirements:
            raise PortError("conflict", "allocation member is retired")
        if self._pending_key(key):
            raise PortError("conflict", "allocation member awaits retirement")
        if key not in self._live_keys() and allocation["id"] not in self.member_histories:
            raise PortError("conflict", "allocation member has unproven history")

    def _validate_members(self):
        # Refuses a path around the retirement gate in an allocation with
        # complete history, and accepts every legacy state.
        if not self.member_retirements and not self.member_histories:
            return
        if self._live_keys() & self.member_retirements.keys():
            raise PortError("schema", "retired member is referenced")
        for key, fact in self.member_retirements.items():
            allocation = self.allocations.get(fact["allocation"])
            if fact["phase"] not in ("pending", "acknowledged") or allocation is None or allocation["state"] != "adopted" or key not in (allocation["keys"] or []):
                raise PortError("schema", "member retirement names no Adopted member")
            if fact["phase"] == "pending" and not self._pending_key(key):
                raise PortError("schema", "pending member retirement has no work")
        if self.member_histories - self.allocations.keys():
            raise PortError("schema", "member history names no allocation")
        for id in self.member_histories:
            allocation = self.allocations[id]
            if allocation["state"] == "adopted" and any(self._pending_key(key) and key not in self.member_retirements for key in allocation["keys"] or []):
                raise PortError("schema", "pending work of a tracked member has no retirement")

    def _detach(self, grant, dataset):
        grant["datasets"].remove(dataset)
        if not grant["datasets"]:
            self.grants[grant["id"]] = {"id": grant["id"], "version": grant["version"]}

    def _allocation_of(self, key):
        return next((a for a in self.allocations.values() if key in (a["keys"] or [])), None)

    def _adoptions(self, attachments):
        # Check, before the write commits, that each Pending allocation of an
        # attached key has the owner and use the reference names; the write
        # adopts the returned allocations. attachments are (key, owner, use).
        adopted = []
        for key, owner, use in attachments:
            allocation = self._allocation_of(key) if key else None
            if allocation is None:
                continue
            if allocation["state"] in ("aborted", "released"):
                raise PortError("conflict", "key belongs to an abandoned allocation")
            # A shared grant or a re-registered holder key keeps its use, not its first owner.
            if allocation["state"] == "adopted":
                self._member_eligible(allocation, key, use)
                continue
            if not owner or allocation["owner"] != owner or allocation["spec"]["use"] != use:
                raise PortError("conflict", "key belongs to an allocation of another owner or use")
            adopted.append(allocation)
        return adopted

    def _version(self, count=1):
        if self.version + count >= 2**64:
            raise PortError("internal", "repository versions exhausted")
        return self.version + count

    def _output(self, method, input, cancelled):
        if method == "capabilities":
            return {"contract": REPOSITORY_WIRE_CONTRACT, "repository_version": REPOSITORY_WIRE_VERSION}
        if method == "begin_key_allocation":
            id_value(input["owner"])
            validate_spec(input["spec"])
            stored = self.allocations.get(input["id"])
            if stored is not None:
                if stored["owner"] != input["owner"] or spec_key(stored["spec"]) != spec_key(input["spec"]):
                    raise PortError("conflict", "allocation has another owner or Spec")
                return {"allocation": stored, "transition": False}
            allocation = {"id": input["id"], "owner": input["owner"], "spec": deepcopy(input["spec"]), "state": "pending", "keys": None}
            self.allocations[input["id"]] = allocation
            # Only a new row has a complete member history; a replay never adds one.
            self.member_histories.add(input["id"])
            return {"allocation": allocation, "transition": False}
        if method == "record_allocated_keys":
            allocation = self.allocations.get(input["id"])
            if allocation is None:
                raise PortError("not_found", "allocation not found")
            keys = input["keys"]
            if not isinstance(keys, list) or len(keys) != allocation["spec"]["count"] or len(set(map(str, keys))) != len(keys):
                raise PortError("malformed", "allocation batch differs from its Spec")
            for key in keys:
                id_value(key)
            if allocation["keys"] is not None:
                if allocation["keys"] != keys:
                    raise PortError("conflict", "allocation recorded another batch")
                return {"allocation": allocation, "transition": allocation["state"] != "pending"}
            if allocation["state"] != "pending":
                return {"allocation": allocation, "transition": True}
            if any(self._allocation_of(key) or key in self._live_keys() or self._pending_key(key) for key in keys):
                raise PortError("conflict", "allocated key is already held")
            allocation["keys"] = list(keys)
            return {"allocation": allocation, "transition": False}
        if method == "abort_key_allocation":
            id_value(input["owner"])
            allocation = self.allocations.get(input["id"])
            if allocation is None:
                raise PortError("not_found", "allocation not found")
            if allocation["owner"] != input["owner"]:
                raise PortError("conflict", "allocation has another owner")
            if allocation["state"] == "adopted":
                return {"allocation": allocation, "transition": True}
            if allocation["state"] == "pending":
                allocation["state"] = "aborted"
            return {"allocation": allocation, "transition": False}
        if method == "list_key_releases":
            return sorted(a["id"] for a in self.allocations.values() if a["state"] == "aborted")
        if method == "acknowledge_key_release":
            id_value(input["id"])
            allocation = self.allocations.get(input["id"])
            if allocation is None:
                raise PortError("not_found", "allocation not found")
            if allocation["state"] in ("pending", "adopted"):
                return {"allocation": allocation, "transition": True}
            allocation["state"] = "released"
            return {"allocation": allocation, "transition": False}
        if method == "key_referenced":
            id_value(input["key_id"])
            return {"referenced": input["key_id"] in self._live_keys() or self._pending_key(input["key_id"])}
        if method == "retire_unallocated_key":
            key = input["key_id"]
            id_value(key)
            if self._allocation_of(key):
                raise PortError("conflict", "key belongs to an allocation")
            if key in self._live_keys():
                raise PortError("conflict", "key still referenced")
            # A terminal decision keeps its grant keys as history after acknowledgement.
            if any(key in end["holder_keys"] or key in end["grant_keys"] for end in self.ends.values()):
                raise PortError("conflict", "key belongs to a terminal decision")
            self.grant_keys.add(key)
            return {}
        if method == "lookup_key_allocation":
            allocation = self.allocations.get(input["id"])
            return {"allocation": allocation, "ok": allocation is not None}
        if method == "key_allocation_of":
            id_value(input["key_id"])
            allocation = self._allocation_of(input["key_id"])
            return {"allocation": allocation, "ok": allocation is not None}
        if method == "lookup_issuance_end":
            end = deepcopy(self.ends.get(input["id"]))
            if end:
                end["new_decision"] = False
                live = self._live_keys()
                end["holder_keys"] = [key for key in end["holder_keys"] if key not in live]
                end["grant_keys"] = [key for key in end["grant_keys"] if key in self.grant_keys and key not in live]
            return {"end": end, "ok": end is not None}
        if method == "acknowledge_issuance_key_deletions":
            canonical(input["holder_keys"])
            canonical(input["grant_keys"])
            end = self.ends.get(input["id"])
            if end is None:
                raise PortError("not_found", "terminal decision not found")
            if any(key not in end["grant_keys"] for key in input["grant_keys"]):
                raise PortError("conflict", "key outside terminal decision")
            self._acknowledge({key for key in input["holder_keys"] if key in end["holder_keys"]} | (set(input["grant_keys"]) & self.grant_keys))
            end["holder_keys"] = [key for key in end["holder_keys"] if key not in input["holder_keys"]]
            self.grant_keys.difference_update(input["grant_keys"])
            return {}
        if method == "put_issuance_end":
            record = input["record"]
            existing = self._output("lookup_issuance_end", {"id": record["ID"]}, cancelled)["end"]
            if existing:
                return {"end": existing, "transition": existing["mode"] != input["mode"] or not existing["holder_keys"] and not existing["grant_keys"]}
            if record["State"] not in ["started", "deferred"] or input["mode"] == "reconcile" and (record["State"] != "started" or not record["Issued"] and not input["has_cause"]):
                raise PortError("transition", "invalid terminal transition")
            identity = record["CredentialIssuer"] + "\0" + record["CredentialIdentifier"] if record["CredentialIdentifier"] else "batch" + record["ID"]
            dataset = record["Refresh"]["Dataset"] if record.get("Refresh") else base64.urlsafe_b64encode(hashlib.sha256(identity.encode()).digest()).rstrip(b"=").decode()
            issued, remove = record["Issued"] or [], set()
            all_match, failure = bool(issued), "observed_failure" if input["has_cause"] else "none"
            for entry in issued:
                stored = self.records.get(entry["ID"])
                matches = stored is not None and stored["dataset"] == dataset and stored["bound_key"] == entry["BoundKey"] and stored["policy_digest"] == entry["PolicyDigest"]
                all_match = all_match and matches
                if input["mode"] != "reconcile" and matches:
                    remove.add(entry["ID"])
                if input["mode"] == "reconcile" and not input["has_cause"] and not matches and failure == "none":
                    failure = "different_record" if stored is not None else "missing_batch"
            completed = input["mode"] == "reconcile" and all_match
            retained = {id: r for id, r in self.records.items() if id not in remove}
            used = {r["bound_key"] for r in retained.values()}
            next_grants = deepcopy(self.grants)
            affected = {self.records[id]["dataset"] for id in remove}
            for id, grant in next_grants.items():
                datasets = [d for d in grant.get("datasets", []) if d not in affected or any(r["dataset"] == d for r in retained.values())]
                if datasets != grant.get("datasets", []):
                    next_grants[id] = {**grant, "datasets": datasets} if datasets else {"id": grant["id"], "version": grant["version"]}
            used.update(key_id for grant in next_grants.values() for key_id in grant_key_ids(grant))
            # A decision queues or aborts only what it owns: the issuance's holder
            # allocations and the named flow's grant allocations. A key no
            # allocation records keeps the earlier ID-based path.
            def authorized(key_id, owner, uses):
                allocation = self._allocation_of(key_id)
                return allocation is None or bool(owner) and allocation["owner"] == owner and allocation["spec"]["use"] in uses
            flow_owner = "issuance-flow/" + input["candidate_key_flow"] if input.get("candidate_key_flow") else ""
            facts = {}
            candidates = {key_id for key_id in input.get("candidate_grant_keys", []) if authorized(key_id, flow_owner, ("dpop", "client_instance"))} if not completed else set()
            retired = sorted(key_id for key_id in (candidates | {key_id for grant in self.grants.values() for key_id in grant_key_ids(grant)}) - used
                             if self._retire_member(key_id, facts))
            holder = sorted(k["id"] for k in record["BoundKeys"] or []
                            if k["id"] not in used and authorized(k["id"], "issuance/" + record["ID"], ("credential_binding",)) and self._retire_member(k["id"], facts))
            end = {"new_decision": False, "id": record["ID"], "mode": input["mode"], "state": "completed" if completed else "failed", "dataset": dataset,
                   "credential_ids": [i["ID"] for i in issued] if completed else [], "by_user": input["mode"] == "fail_by_user",
                   "failure": "none" if completed else "observed_failure" if failure == "none" else failure, "holder_keys": holder, "grant_keys": retired}
            validate_end(end)
            for allocation in self.allocations.values():
                if allocation["state"] == "pending" and (allocation["owner"] == "issuance/" + record["ID"] or candidates & set(allocation["keys"] or [])):
                    allocation["state"] = "aborted"
            self.records, self.grants = retained, next_grants
            self.grant_keys.update(retired)
            self.member_retirements.update(facts)
            self.ends[end["id"]] = deepcopy(end)
            return {"end": {**end, "new_decision": True}, "transition": False}

        if method == "get":
            if input["id"] not in self.records:
                raise PortError("not_found", "credential not found")
            return self.records[input["id"]]
        if method == "list":
            records = []
            for id in sorted(self.records):
                if cancelled():
                    raise PortError("call_cancelled", "repository list cancelled")
                records.append(self.records[id])
            return records
        if method == "add":
            records, write = input["records"], input["grant"]
            if input["issuance_id"] and input["issuance_id"] in self.ends:
                raise PortError("transition", "issuance is terminal")
            if not records:
                return 0
            dataset = records[0]["dataset"]
            if not dataset or any(record["dataset"] != dataset for record in records):
                raise PortError("internal", "batch requires one nonempty dataset")
            ids = [record_id(record) for record in records]
            if len(set(ids)) != len(ids) or any(id in self.records for id in ids):
                raise PortError("conflict", "credential already stored")
            previous = self._grant(dataset)
            shared = self.grants.get(write["id"])
            reference, join = write["reference_only"], write["join_version"]
            matches = write["expect"] == (previous["version"] if previous else 0)
            if reference and (not shared or shared["version"] != write["expect"] or dataset not in shared.get("datasets", []) or
                              any(write.get(field) and write[field] != shared.get(field) for field in GRANT_KEY_FIELDS)):
                raise PortError("conflict", "grant reference conflict")
            attaches = write["value"] is not None and matches and ((shared is None and join == 0) or (shared is not None and bool(shared.get("datasets")) and join == shared["version"]))
            if write["value"] is not None and join == 0 and (shared or not matches):
                raise PortError("conflict", "grant version conflict")
            if attaches:
                if shared and any(shared.get(field, "") != write.get(field, "") for field in GRANT_KEY_FIELDS):
                    raise PortError("conflict", "grant key differs")
                if any(self._pending_key(key_id) for key_id in grant_key_ids(write)):
                    raise PortError("conflict", "grant key pending deletion")
            keys = {record["bound_key"]: (id, record) for id, record in self.records.items() if record["bound_key"]}
            for id, record in zip(ids, records):
                key = record["bound_key"]
                if not key:
                    continue
                id_value(key)
                if self._pending_key(key):
                    raise PortError("conflict", "holder key pending deletion")
                if key in keys:
                    old_id, old = keys[key]
                    if (input["issuance_id"] or len(records) != 1 or old["dataset"] != old_id or record["dataset"] != id
                            or old["issuance"]["credential_issuer"] or record["issuance"]["credential_issuer"]
                            or json_text(old["holder_public"]) != json_text(record["holder_public"])):
                        raise PortError("bound_key", "holder key already bound")
                keys[key] = (id, record)
            attached = (shared or write) if attaches else {}
            holder_owner = "issuance/" + input["issuance_id"] if input["issuance_id"] else ""
            grant_owner = "issuance-flow/" + write["key_flow"] if write.get("key_flow") else ""
            adopted = self._adoptions([(record["bound_key"], holder_owner, "credential_binding") for record in records] +
                                      [(attached.get("key_id"), grant_owner, "dpop"), (attached.get("client_instance_key_id"), grant_owner, "client_instance")])
            last = self._version(len(records) + int(attaches and shared is None))
            pending = deepcopy(records)
            for index, record in enumerate(pending, start=self.version + 1):
                record["version"] = record["added_version"] = index
            previous_keys = [key_id for grant in self.grants.values() for key_id in grant_key_ids(grant)]
            self.records.update(zip(ids, pending))
            if attaches:
                if previous and previous["id"] != write["id"]:
                    self._detach(previous, dataset)
                if shared is None:
                    shared = {"id": write["id"], "key_id": write["key_id"], "datasets": []}
                    if write.get("client_instance_key_id"):
                        shared["client_instance_key_id"] = write["client_instance_key_id"]
                if not shared.get("datasets"):
                    shared["value"], shared["version"] = write["value"], last
                if dataset not in shared["datasets"]:
                    shared["datasets"].append(dataset)
                    shared["datasets"].sort()
                self.grants[write["id"]] = shared
                self._retire_keys(previous_keys)
            for allocation in adopted:
                allocation["state"] = "adopted"
            self.version = last
            return shared["version"] if attaches or reference else 0
        if method == "put":
            record, expect = input["record"], input["expect"]
            id = record_id(record)
            current = self.records.get(id)
            if current is None:
                raise PortError("not_found", "credential not found")
            if current["version"] != expect:
                raise PortError("conflict", "record version conflict")
            if (record["dataset"], record["bound_key"], json_text(record["holder_public"])) != (current["dataset"], current["bound_key"], json_text(current["holder_public"])):
                raise PortError("internal", "immutable record identity changed")
            next_version = self._version()
            stored = deepcopy(record)
            stored.update(version=next_version, added_version=current["added_version"], holder_public=deepcopy(current["holder_public"]))
            self.records[id], self.version = stored, next_version
            return self.version
        if method in ("delete", "retire_credential"):
            current = self.records.get(input["id"])
            if current is None:
                raise PortError("not_found", "credential not found")
            if current["added_version"] != input["added_version"]:
                raise PortError("conflict", "record added version conflict")
            del self.records[input["id"]]
            dataset = current["dataset"]
            grant = self._grant(dataset)
            if grant and not any(record["dataset"] == dataset for record in self.records.values()):
                keys = grant_key_ids(grant)
                self._detach(grant, dataset)
                self._retire_keys(keys)
            if method == "retire_credential":
                self._retire_keys([current["bound_key"]])
            return {}
        if method == "lookup_grant":
            grant = self._grant(input["dataset"])
            empty = {"id": "", "key_id": "", "datasets": None, "value": None, "version": 0}
            return {"grant": grant or empty, "ok": grant is not None}
        if method == "put_grant":
            members = input.get("expect_datasets")
            if not isinstance(input.get("id"), str) or not input["id"] or not isinstance(members, list) or any(not isinstance(d, str) or not d for d in members):
                raise PortError("malformed", "invalid grant ID")
            if not input["expect"] or input["value"] is None or not members or members != sorted(set(members)):
                raise PortError("internal", "invalid grant update")
            grant = self.grants.get(input["id"])
            if not grant or not grant.get("datasets"):
                raise PortError("not_found", "grant not found")
            if grant["version"] != input["expect"] or sorted(grant["datasets"]) != members:
                raise PortError("conflict", "grant version or membership conflict")
            if any(not any(record["dataset"] == dataset for record in self.records.values()) for dataset in members):
                raise PortError("not_found", "grant member not found")
            next_version = self._version()
            grant["value"], grant["version"] = input["value"], next_version
            self.version = next_version
            return next_version
        if method == "delete_grant":
            grant = self._grant(input["dataset"])
            if grant:
                if grant["version"] != input["expect"]:
                    raise PortError("conflict", "grant version conflict")
                self.grants[grant["id"]] = {"id": grant["id"], "version": grant["version"]}
                self._retire_keys(grant_key_ids(grant))
            return {}
        if method == "list_pending_key_deletions":
            return sorted(self.grant_keys)
        if method == "acknowledge_key_deletion":
            key = input["id"]
            if key not in self.grant_keys:
                return {}
            if key in self._live_keys():
                raise PortError("conflict", "key still referenced")
            self._acknowledge({key})
            self.grant_keys.remove(key)
            for end in self.ends.values():
                end["holder_keys"] = [holder for holder in end["holder_keys"] if holder != key]
            return {}
        raise PortError("internal", f"unknown repository method: {method}")


def bytes_value(value):
    if not isinstance(value, str):
        raise PortError("malformed", "invalid base64 bytes")
    try:
        base64.b64decode(value.replace("\r", "").replace("\n", ""), validate=True)
    except ValueError as cause:
        raise PortError("malformed", f"invalid base64 bytes: {cause}") from cause


def validate_record(record):
    required(record, ["schema", "version", "added_version", "raw", "format", "verification", "status", "dataset", "bound_key", "holder_public", "issuance", "last_presentation_prepared_at", "policy_digest"], ["raw", "status", "holder_public"])
    if record["holder_public"] is not None:
        if not record["bound_key"]:
            raise PortError("malformed", "holder public requires BoundKey")
        public_key(record["holder_public"])
    if type(record["schema"]) is not int or record["schema"] != 1:
        raise PortError("internal", "invalid record schema")
    uint(record["version"])
    uint(record["added_version"])
    if record["raw"] is not None:
        bytes_value(record["raw"])
    for field in ["format", "dataset", "bound_key", "policy_digest", "last_presentation_prepared_at"]:
        if not isinstance(record[field], str):
            raise PortError("malformed", "invalid record field")
    id_value(record["dataset"])


KEY_USES = ["client_instance", "credential_binding", "dpop"]
KEY_ALGORITHMS = ["ES256", "ES384", "ES512", "EdDSA"]


def validate_spec(spec):
    required(spec, ["algorithm", "count", "storage", "use", "user_authentication"], ["storage", "user_authentication"])
    if spec["algorithm"] not in KEY_ALGORITHMS or type(spec["count"]) is not int or spec["count"] < 1 or spec["use"] not in KEY_USES:
        raise PortError("malformed", "invalid allocation Spec")
    for name in ["storage", "user_authentication"]:
        if spec[name] is not None and (not isinstance(spec[name], list) or any(not isinstance(v, str) for v in spec[name])):
            raise PortError("malformed", "invalid allocation Spec")


def spec_key(spec):
    # Protection lists compare in order, with null and empty lists equal.
    return (spec["algorithm"], spec["count"], spec["use"], spec.get("storage") or [], spec.get("user_authentication") or [])


def required(value, fields, nullable=()):
    if not isinstance(value, dict) or set(value) != set(fields) or any(value[field] is None and field not in nullable for field in fields):
        raise PortError("malformed", "missing or unknown repository member")


def uint(value):
    if type(value) is not int or not 0 <= value < 2**64:
        raise PortError("malformed", "invalid uint64")


def id_value(value):
    if not isinstance(value, str) or not 1 <= len(value.encode("utf-8")) <= 32768:
        raise PortError("malformed", "invalid ID")


def canonical(ids):
    if not isinstance(ids, list) or ids != sorted(set(ids)):
        raise PortError("malformed", "noncanonical keys")
    for id in ids:
        id_value(id)


def validate_end(end):
    required(end, ["new_decision", "id", "mode", "state", "dataset", "credential_ids", "by_user", "failure", "holder_keys", "grant_keys"])
    id_value(end["id"])
    id_value(end["dataset"])
    canonical(end["holder_keys"])
    canonical(end["grant_keys"])
    ids = end["credential_ids"]
    if type(end["new_decision"]) is not bool or type(end["by_user"]) is not bool or end["mode"] not in ["reconcile", "fail", "fail_by_user"] or end["by_user"] != (end["mode"] == "fail_by_user") or not isinstance(ids, list) or len(set(ids)) != len(ids):
        raise PortError("schema", "invalid terminal facts")
    for id in ids:
        id_value(id)
    if end["state"] == "completed":
        valid = end["mode"] == "reconcile" and bool(ids) and end["failure"] == "none"
    else:
        valid = end["state"] == "failed" and not ids and end["failure"] in ["missing_batch", "different_record", "observed_failure"] and (end["mode"] == "reconcile" or end["failure"] == "observed_failure")
    if not valid:
        raise PortError("schema", "invalid terminal result")


def validate_end_request(input):
    if type(input["has_cause"]) is not bool or input["mode"] not in ["reconcile", "fail", "fail_by_user"] or input["mode"] != "reconcile" and not input["has_cause"]:
        raise PortError("malformed", "invalid end command")
    record = input["record"]
    if "candidate_key_flow" in input:
        id_value(input["candidate_key_flow"])
        if not input.get("candidate_grant_keys"):
            raise PortError("issuance_malformed", "candidate key flow without candidate keys")
    if "candidate_grant_keys" in input:
        keys = input["candidate_grant_keys"]
        canonical(keys)
        if keys and (input["mode"] != "reconcile" or record.get("Refresh") or len(keys) > 2):
            raise PortError("issuance_malformed", "unexpected candidate grant keys")
    fields = ["Schema", "ID", "State", "CredentialIssuer", "Policy", "Types", "BoundKeys", "NotBefore", "CredentialIdentifier", "Issued"]
    required(record, fields + (["Refresh"] if "Refresh" in record else []), ["Types", "BoundKeys", "Issued", "Refresh"])
    if record["Schema"] != 1:
        raise PortError("schema", "invalid issuance schema")
    id_value(record["ID"])
    if "\0" in record["ID"] or not isinstance(record["CredentialIssuer"], str) or not record["CredentialIssuer"] or "\0" in record["CredentialIssuer"] or not isinstance(record["CredentialIdentifier"], str) or record["State"] not in ["started", "deferred", "completed", "failed"]:
        raise PortError("issuance_malformed", "invalid issuance identity")
    for field in ["Types", "BoundKeys", "Issued"]:
        if record[field] is not None and not isinstance(record[field], list):
            raise PortError("issuance_malformed", "invalid issuance arrays")
    issued, bound = record["Issued"] or [], record["BoundKeys"] or []
    if len({i["ID"] for i in issued}) != len(issued) or len({k["id"] for k in bound}) != len(bound) or record["State"] == "completed" and not issued or record["State"] in ["deferred", "failed"] and issued or not issued and record["CredentialIdentifier"]:
        raise PortError("issuance_malformed", "invalid issuance state")
    policy = record["Policy"]
    required(policy, ["Formats", "Issuers", "DIDMethods", "SigningAlgorithms", "RequireKeyBinding", "Status", "ClockSkew"], ["Formats", "Issuers", "DIDMethods", "SigningAlgorithms"])
    required(policy["Status"], ["RequireReference", "RefuseUnchecked"])
    if type(policy["ClockSkew"]) is not int or not 0 <= policy["ClockSkew"] < 2**63 or type(policy["RequireKeyBinding"]) is not bool or any(type(policy["Status"][f]) is not bool for f in ["RequireReference", "RefuseUnchecked"]):
        raise PortError("issuance_malformed", "invalid stored policy")
    for values in [policy["Formats"], policy["DIDMethods"], policy["SigningAlgorithms"], record["Types"]]:
        if values is not None and (not isinstance(values, list) or any(not isinstance(v, str) for v in values)):
            raise PortError("issuance_malformed", "invalid policy arrays")
    rules = policy["Issuers"]
    if rules is not None and not isinstance(rules, list):
        raise PortError("issuance_malformed", "invalid issuer rules")
    ordered_rules = [] if rules is not None else None
    for rule in rules or []:
        required(rule, ["CredentialIssuer", "KeyResolution", "Binding", "Mapped"], ["Mapped"])
        resolution, binding = rule["KeyResolution"], rule["Binding"]
        if not isinstance(rule["CredentialIssuer"], str) or not isinstance(resolution, str) or resolution not in ["x5c", "jwt-vc-issuer", "did", "federation"] and not (resolution.startswith("host:") and len(resolution) > 5) or binding not in ["none", "san", "mapping"] or binding == "san" and resolution != "x5c" or binding == "mapping" and not rule["Mapped"] or resolution == "did" and not policy["DIDMethods"] or rule["Mapped"] is not None and (not isinstance(rule["Mapped"], list) or any(not isinstance(v, str) for v in rule["Mapped"])):
            raise PortError("issuance_malformed", "invalid issuer rule")
        ordered_rules.append({k: rule[k] for k in ["CredentialIssuer", "KeyResolution", "Binding", "Mapped"]})
    if rules and len({r["CredentialIssuer"] for r in rules}) != len(rules):
        raise PortError("issuance_malformed", "duplicate issuer rules")
    ordered = {"Formats": policy["Formats"], "Issuers": ordered_rules, "DIDMethods": policy["DIDMethods"], "SigningAlgorithms": policy["SigningAlgorithms"], "RequireKeyBinding": policy["RequireKeyBinding"], "Status": {k: policy["Status"][k] for k in ["RequireReference", "RefuseUnchecked"]}, "ClockSkew": policy["ClockSkew"]}
    encoded = json.dumps(ordered, ensure_ascii=False, separators=(",", ":"))
    for character in "<>&\u2028\u2029":
        encoded = encoded.replace(character, "\\u%04x" % ord(character))
    digest = base64.urlsafe_b64encode(hashlib.sha256(encoded.encode()).digest()).rstrip(b"=").decode()
    for ref in bound:
        required(ref, ["id", "public", "algorithm"])
        id_value(ref["id"])
        public_key(ref["public"], "issuance_malformed")
    try:
        text = record["NotBefore"]
        shifted = text.startswith("0000-")
        not_before = datetime.fromisoformat(("0400-" + text[5:] if shifted else text).replace("Z", "+00:00"))
    except (ValueError, TypeError) as cause:
        raise PortError("issuance_malformed", f"invalid deferred time: {cause}") from cause
    fraction = re.search(r"\.(\d+)", text)
    zero_time = not_before == datetime(401 if shifted else 1, 1, 1, tzinfo=timezone.utc) and not (fraction and any(c != "0" for c in fraction[1]))
    if (record["State"] == "deferred") == zero_time:
        raise PortError("issuance_malformed", "deferred time differs from state")
    if record.get("Refresh") is not None:
        refresh = record["Refresh"]
        required(refresh, ["GrantID", "ConfigurationID", "Dataset", "Version"])
        id_value(refresh["GrantID"])
        id_value(refresh["Dataset"])
        uint(refresh["Version"])
        if not refresh["Version"] or not isinstance(refresh["ConfigurationID"], str):
            raise PortError("issuance_malformed", "invalid refresh context")
    issued_keys = set()
    for entry in issued:
        required(entry, ["ID", "BoundKey", "PolicyDigest"])
        id_value(entry["ID"])
        if entry["PolicyDigest"] != digest or not isinstance(entry["BoundKey"], str) or (entry["BoundKey"] not in {k["id"] for k in bound} if bound else entry["BoundKey"] != ""):
            raise PortError("issuance_malformed", "invalid issuance binding")
        if entry["BoundKey"] and entry["BoundKey"] in issued_keys:
            raise PortError("bound_key", "repeated issuance key")
        issued_keys.add(entry["BoundKey"])


def serve():
    repository = Repository()

    def cancelled():
        print('{"poll":true}', flush=True)
        return parse_json(sys.stdin.readline())["cancelled"]

    for line in sys.stdin:
        try:
            request = parse_json(line)
            output = repository.output(request["method"].removeprefix("repository."), request["request"], cancelled)
            response = {"output": output}
        except PortError as error:
            response = {"error": {"codes": [error.code], "message": str(error)}}
        except Exception as error:
            response = {"error": {"codes": ["internal"], "message": repr(error)}}
        print(json_text(response), flush=True)


def public_key(jwk, code="malformed"):
    def key_bytes(value):
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if not isinstance(jwk, dict) or any(k in jwk for k in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]):
        raise PortError(code, "invalid public JWK")
    try:
        if jwk.get("kty") == "EC":
            curve = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1, "P-521": ec.SECP521R1}[jwk["crv"]]()
            ec.EllipticCurvePublicNumbers(int.from_bytes(key_bytes(jwk["x"]), "big"), int.from_bytes(key_bytes(jwk["y"]), "big"), curve).public_key()
        elif jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
            ed25519.Ed25519PublicKey.from_public_bytes(key_bytes(jwk["x"]))
        elif jwk.get("kty") == "RSA":
            modulus = int.from_bytes(key_bytes(jwk["n"]), "big")
            if modulus.bit_length() < 2048:
                raise ValueError("RSA modulus below 2048 bits")
            rsa.RSAPublicNumbers(int.from_bytes(key_bytes(jwk["e"]), "big"), modulus).public_key()
        else:
            raise ValueError("unsupported public key type")
    except (KeyError, ValueError, TypeError) as cause:
        raise PortError(code, f"invalid bound public key: {cause}") from cause


if __name__ == "__main__":
    serve()
