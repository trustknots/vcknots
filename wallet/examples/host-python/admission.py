"""Candidate admission transitions for an isolated test host.

Nothing in the shipped host dispatch or capability report reaches this module.
A test constructs AdmissionHost with the candidate revision its fixture names.
The state is host-owned and minimal: admission rows, creation memos,
reservations, grants, record IDs, terminal issuance IDs and the store version.
Holder keys, grant keys and key allocations stay with repository.py.

Each call validates its request first, then decides and applies under one
lock. Only a decision that uses time samples the clock, inside that lock. A decision returns its output and, separately, the next
state; a refusal returns no state, so the stored state is unchanged.
"""

import base64
import hashlib
import json
import re
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from threading import Lock

from repository import PortError, bytes_value, id_value, json_text, parse_json, record_id, required, uint, validate_record

MAX_UINT64 = 2**64 - 1
SECOND = 10**9
DEFAULT_LIFETIME = 30 * 24 * 3600 * SECOND
MAX_LIFETIME = 365 * 24 * 3600 * SECOND
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
INSTANT = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z")
NAMESPACE = re.compile(r"[0-9a-f]{32}")
ADMISSION_ID = re.compile(r"a/([1-9][0-9]*)")
INTEGER = re.compile(r"-?[1-9][0-9]*|0")
# Go's zero time is its unobservable clock sample.
GO_ZERO = -62135596800 * 10**9

METHODS = {
    "repository.allocate_admission": ["request", "policy", "generation"],
    "repository.update_admission_status": ["admission", "generation"],
    "repository.get_admission": ["admission"],
    "repository.lookup_add_receipt": ["admission", "issuance_id"],
    "repository.add_admitted": ["admission", "issuance_id", "records", "grant", "generation"],
    "repository.put_admitted_refresh_grant": ["admission", "update", "generation"],
}


def parse_instant(value):
    """Return nanoseconds since the Unix epoch for a canonical UTC RFC 3339 instant."""
    match = INSTANT.fullmatch(value) if isinstance(value, str) else None
    if not match:
        raise PortError("malformed", "instant is not canonical UTC RFC 3339")
    year, month, day, hour, minute, second, fraction = match.groups()
    try:
        moment = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second), tzinfo=timezone.utc)
    except ValueError as cause:
        raise PortError("malformed", "instant is not a calendar time") from cause
    delta = moment - EPOCH
    nanos = (delta.days * 86400 + delta.seconds) * SECOND + int((fraction or "").ljust(9, "0"))
    if format_instant(nanos) != value:
        raise PortError("malformed", "instant is not canonical UTC RFC 3339")
    return nanos


def format_instant(nanos):
    seconds, rest = divmod(nanos, SECOND)
    moment = EPOCH + timedelta(seconds=seconds)
    text = f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}T{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d}"
    return text + (f".{rest:09d}".rstrip("0") if rest else "") + "Z"


def representable(nanos):
    try:
        return 1 <= (EPOCH + timedelta(seconds=nanos // SECOND)).year <= 9999
    except OverflowError:
        return False


def canonical_digest(value):
    """Base64 SHA-256 of sorted-key JSON with ASCII escapes, as admission.mjs writes it."""
    return base64.b64encode(hashlib.sha256(json_text(value).encode("ascii")).digest()).decode()


def strict_integer(source):
    if not INTEGER.fullmatch(source):
        raise PortError("malformed", "noncanonical integer")
    return int(source)


def parse_request(raw):
    """Parse one request with the hosts' JSON parser. Typed numbers must be
    canonical integers; numbers inside holder_public keep their exact token."""
    try:
        return parse_json(raw, strict_integer)
    except ValueError as cause:
        raise PortError("malformed", f"invalid JSON: {cause}") from cause


def namespace_value(value):
    if not isinstance(value, str) or not NAMESPACE.fullmatch(value):
        raise PortError("malformed", "namespace requires 32 lowercase hex characters")


def ref_value(ref):
    required(ref, ["namespace", "id"])
    namespace_value(ref["namespace"])
    match = ADMISSION_ID.fullmatch(ref["id"]) if isinstance(ref["id"], str) else None
    if not match or int(match.group(1)) > MAX_UINT64:
        raise PortError("malformed", "invalid admission ID")


def creation_value(request):
    required(request, ["namespace", "retry_id", "not_after", "kind", "dataset"])
    namespace_value(request["namespace"])
    retry = request["retry_id"]
    try:
        decoded = base64.urlsafe_b64decode(retry + "=") if isinstance(retry, str) and len(retry) == 43 else b""
    except ValueError:
        decoded = b""
    if len(decoded) != 32 or base64.urlsafe_b64encode(decoded).rstrip(b"=").decode() != retry:
        raise PortError("malformed", "RetryID requires 32 bytes as unpadded base64url")
    parse_instant(request["not_after"])
    if request["kind"] == "initial":
        if request["dataset"] != "":
            raise PortError("malformed", "initial creation names a Dataset")
    elif request["kind"] == "refresh":
        id_value(request["dataset"])
    else:
        raise PortError("malformed", "unknown admission kind")


def lifetime_value(policy):
    required(policy, ["lifetime"])
    lifetime = policy["lifetime"]
    if type(lifetime) is not int or not 0 <= lifetime <= MAX_LIFETIME:
        raise PortError("malformed", "admission lifetime outside [0, 365 days]")
    return lifetime or DEFAULT_LIFETIME


def grant_write_value(records, write):
    fields = ["id", "key_id", "expect", "value", "reference_only", "join_version"]
    fields += [field for field in ["client_instance_key_id", "key_flow"] if isinstance(write, dict) and field in write]
    required(write, fields, ["value"])
    uint(write["expect"])
    uint(write["join_version"])
    if write["value"] is not None:
        bytes_value(write["value"])
    if type(write["reference_only"]) is not bool or any(not isinstance(write.get(f, ""), str) for f in ["id", "key_id", "client_instance_key_id", "key_flow"]):
        raise PortError("malformed", "invalid GrantWrite")
    keys = [write[f] for f in ["key_id", "client_instance_key_id"] if write.get(f)]
    if write["reference_only"]:
        if not write["expect"] or write["value"] is not None or write["join_version"]:
            raise PortError("malformed", "invalid reference-only grant")
    elif write["value"] is None and (write["expect"] or write["id"] or keys or write.get("key_flow") or write["join_version"]):
        raise PortError("malformed", "grant metadata requires a value")
    if not records:
        return
    if write.get("key_flow"):
        if not keys:
            raise PortError("malformed", "grant key flow without grant keys")
        id_value(write["key_flow"])
    for key in keys:
        id_value(key)
    if write["value"] is not None or write["reference_only"]:
        id_value(write["id"])


def update_value(update):
    required(update, ["id", "expect", "expect_datasets", "value"])
    id_value(update["id"])
    uint(update["expect"])
    bytes_value(update["value"])
    members = update["expect_datasets"]
    if not isinstance(members, list):
        raise PortError("malformed", "invalid membership")
    for member in members:
        id_value(member)
    if not update["expect"] or not members or members != sorted(set(members), key=lambda m: m.encode()):
        raise PortError("malformed", "grant update requires a version and canonical complete membership")


def validate_input(method, input):
    """Check one request's shape before stored state is read; return what the decision needs."""
    required(input, METHODS[method])
    for name in ["generation"]:
        if name in input:
            uint(input[name])
    if "admission" in input:
        ref_value(input["admission"])
    if "issuance_id" in input:
        id_value(input["issuance_id"])
    prepared = {}
    if method == "repository.allocate_admission":
        creation_value(input["request"])
        prepared["lifetime"] = lifetime_value(input["policy"])
    elif method == "repository.add_admitted":
        records = input["records"]
        if not isinstance(records, list):
            raise PortError("malformed", "invalid records")
        receipt_records = []
        for record in records:
            validate_record(record)
            if record["raw"] is None:
                raise PortError("malformed", "record without raw bytes")
            if record["bound_key"]:
                id_value(record["bound_key"])
            receipt_record = {k: v for k, v in record.items() if k not in ("version", "added_version", "last_presentation_prepared_at")}
            # The wire field changed, but previously recorded receipt digests are stable.
            receipt_record["last_presented"] = record["last_presentation_prepared_at"]
            receipt_records.append(receipt_record)
        if records and any(record["dataset"] != records[0]["dataset"] for record in records):
            raise PortError("malformed", "Add requires one non-empty Dataset")
        grant_write_value(records, input["grant"])
        prepared["ids"] = [record_id(record) for record in records]
        prepared["request"] = canonical_digest({"admission": input["admission"], "issuance_id": input["issuance_id"], "grant": input["grant"],
                                                "records": receipt_records})
    elif method == "repository.put_admitted_refresh_grant":
        update_value(input["update"])
        prepared["request"] = canonical_digest(input["update"])
    return prepared


class AdmissionHost:
    """One isolated candidate Repository host. clock returns nanoseconds or None."""

    def __init__(self, state, version, clock):
        self.state = deepcopy(state)
        self.version = version
        self.clock = clock
        self.lock = Lock()

    def handle(self, method, raw, cancelled=lambda: False):
        """Return the response text for one request text."""
        try:
            return json_text({"output": self.output(method, raw, cancelled)})
        except PortError as error:
            return json_text({"error": {"codes": [error.code], "message": str(error)}})

    def output(self, method, raw, cancelled=lambda: False):
        request = parse_request(raw)
        if not isinstance(request, dict) or type(request.get("repository_version")) is not int or request["repository_version"] != self.version:
            raise PortError("schema", f"repository_version {self.version} required")
        required(request, ["repository_version", "input"] + (["deadline_ms"] if "deadline_ms" in request else []))
        if method not in METHODS:
            raise PortError("unsupported", "unknown repository method")
        input = request["input"]
        prepared = validate_input(method, input)
        with self.lock:
            if cancelled():
                raise PortError("call_cancelled", "repository call cancelled")
            output, state = decide(method, self.state, input, prepared, self.clock)
            if state is not None:
                self.state = state
            return deepcopy(output)


def decide(method, state, input, prepared, clock):
    """Return (output, next state or None) without changing state. Only a
    decision that uses time calls clock, once."""
    draft = deepcopy(state)
    output, changed = DECISIONS[method](draft, input, prepared, clock)
    return output, draft if changed else None


def open_txn(state, generation, clock):
    if generation != state["generation"]:
        raise PortError("stale_writer", "stale writer generation")
    sample = clock()
    if sample is None or sample == GO_ZERO or not representable(sample):
        raise PortError("unavailable", "clock sample unavailable")
    high = state["high_time"]
    return sample if high is None or sample > parse_instant(high) else parse_instant(high)


def held(state, ref):
    row = state["admissions"].get(ref["id"])
    if ref["namespace"] != state["namespace"] or row is None:
        raise PortError("admission_closed", "admission closed")
    return row


def advance(state, effective):
    if state["high_time"] is None or effective > parse_instant(state["high_time"]):
        state["high_time"] = format_instant(effective)
        return True
    return False


def observe(state, row, effective):
    """Commit a first expiry; an active row records the time advance."""
    changed = False
    if row["status"] == "active":
        if effective >= parse_instant(row["admission"]["deadline"]):
            row["status"] = "expired"
            changed = True
        changed = advance(state, effective) or changed
    return {"admission": row["admission"], "status": row["status"]}, changed


def grant_of(state, dataset):
    return next(((gid, g) for gid, g in state["grants"].items() if dataset in g["datasets"]), (None, None))


def allocate(state, input, prepared, clock):
    request = input["request"]
    effective = open_txn(state, input["generation"], clock)
    if request["namespace"] != state["namespace"]:
        raise PortError("admission_closed", "foreign namespace")
    memo = state["creations"].get(request["retry_id"])
    if memo is not None:
        if memo["request"] != request:
            raise PortError("conflict", "RetryID names another creation request")
        result, changed = observe(state, state["admissions"][memo["admission"]], effective)
        return {"result": result, "creation": "replayed"}, changed
    not_after = parse_instant(request["not_after"])
    if effective >= not_after:
        raise PortError("admission_closed", "creation window closed")
    deadline = effective + prepared["lifetime"]
    if not representable(deadline):
        raise PortError("unavailable", "admission deadline is not representable")
    if not_after > deadline:
        raise PortError("credential_malformed", "creation NotAfter exceeds the current lifetime")
    admission = {"ref": None, "origin": format_instant(effective), "deadline": format_instant(deadline), "kind": request["kind"],
                 "grant_id": "", "grant_version": 0, "grant_datasets": [], "dataset": request["dataset"], "generation": state["generation"]}
    if request["kind"] == "refresh":
        grant_id, grant = grant_of(state, request["dataset"])
        if grant is None:
            raise PortError("not_found", "no live grant for the Dataset")
        admission.update(grant_id=grant_id, grant_version=grant["version"], grant_datasets=sorted(grant["datasets"], key=str.encode))
    taken = set(state["grants"]) | set(state["ends"]) | set(state["admissions"]) | set(state["reservations"])
    sequence = state["allocator"]
    while True:
        if sequence == MAX_UINT64:
            raise PortError("unavailable", "admission sequence exhausted")
        sequence += 1
        admission_id, grant_id = f"a/{sequence}", f"{state['namespace']}/g/{sequence}"
        if admission_id not in taken and grant_id not in taken:
            break
    if request["kind"] == "initial":
        if state["version"] == MAX_UINT64:
            raise PortError("unavailable", "Repository versions exhausted")
        state["version"] += 1
        admission["grant_id"] = grant_id
        state["reservations"][grant_id] = {"admission": admission_id, "version": state["version"]}
    admission["ref"] = {"namespace": state["namespace"], "id": admission_id}
    state["allocator"] = sequence
    state["creations"][request["retry_id"]] = {"request": request, "admission": admission_id}
    state["admissions"][admission_id] = {"admission": admission, "status": "active", "recovery_pending": True, "refresh": None, "adds": {}}
    advance(state, effective)
    return {"result": {"admission": admission, "status": "active"}, "creation": "created"}, True


def update_admission_status(state, input, prepared, clock):
    effective = open_txn(state, input["generation"], clock)
    result, changed = observe(state, held(state, input["admission"]), effective)
    return {"result": result}, changed


def get_admission(state, input, prepared, clock):
    row = held(state, input["admission"])
    return {"admission": row["admission"], "status": row["status"], "recovery_pending": row["recovery_pending"]}, False


def lookup_add_receipt(state, input, prepared, clock):
    receipt = held(state, input["admission"])["adds"].get(input["issuance_id"])
    return {"receipt": receipt, "ok": receipt is not None}, False


def own_write(state, row, dataset, write):
    admission = row["admission"]
    if admission["kind"] == "refresh":
        refresh = row["refresh"]
        if refresh is None or dataset != admission["dataset"] or write["value"] is not None or \
                write["reference_only"] and (write["id"] != admission["grant_id"] or write["expect"] != refresh["version"]):
            raise PortError("conflict", "write outside the refresh admission")
        return
    if write["value"] is None and not write["reference_only"]:
        return
    if write["reference_only"] or write["id"] != admission["grant_id"]:
        raise PortError("conflict", "write outside the admission's grant")
    grant = state["grants"].get(write["id"])
    if grant is None and write["id"] in state["reservations"]:
        if write["join_version"]:
            raise PortError("conflict", "a reserved grant has no version to join")
    elif grant is None or not grant["datasets"]:
        raise PortError("conflict", "the admission's grant is not live")


def add_admitted(state, input, prepared, clock):
    records, write, child, ref = input["records"], input["grant"], input["issuance_id"], input["admission"]
    if not records:
        if child in state["ends"]:
            raise PortError("transition", "issuance already ended")
        return {"outcome": "committed", "grant_version": 0}, False
    effective = open_txn(state, input["generation"], clock)
    if child in state["ends"]:
        raise PortError("transition", "issuance already ended")
    row = held(state, ref)
    previous = row["adds"].get(child)
    if previous is not None:
        if previous["request"] != prepared["request"]:
            raise PortError("conflict", "another Add request for this issuance")
        return {"outcome": "replayed", "grant_version": previous["grant_version"]}, False
    dataset = records[0]["dataset"]
    own_write(state, row, dataset, write)
    result, changed = observe(state, row, effective)
    if result["status"] == "expired":
        return {"outcome": "expired", "grant_version": 0}, changed
    ids = prepared["ids"]
    if len(set(ids)) != len(ids) or any(id in state["records"] for id in ids):
        raise PortError("conflict", "record already stored")
    previous_id, previous_grant = grant_of(state, dataset)
    shared = state["grants"].get(write["id"]) if write["id"] else None
    matches = write["expect"] == (previous_grant["version"] if previous_grant else 0)
    if write["reference_only"] and (shared is None or shared["version"] != write["expect"] or dataset not in shared["datasets"]):
        raise PortError("conflict", "reference-only grant differs")
    has_value = write["value"] is not None
    attaches = has_value and matches and (shared is None and not write["join_version"] or shared is not None and shared["datasets"] and write["join_version"] == shared["version"])
    if has_value and not write["join_version"] and (shared is not None or not matches):
        raise PortError("conflict", "grant expectation differs")
    count = len(records) + (1 if attaches and shared is None else 0)
    if state["version"] > MAX_UINT64 - count:
        raise PortError("internal", "Repository versions exhausted")
    for n, id in enumerate(ids, 1):
        state["records"][id] = {"dataset": dataset, "version": state["version"] + n}
    state["version"] += count
    grant_version = 0
    if attaches:
        if previous_grant is not None and previous_id != write["id"]:
            previous_grant["datasets"] = [d for d in previous_grant["datasets"] if d != dataset]
        if shared is None:
            shared = state["grants"][write["id"]] = {"datasets": [], "value": write["value"], "version": state["version"]}
        if dataset not in shared["datasets"]:
            shared["datasets"] = sorted(shared["datasets"] + [dataset], key=str.encode)
        grant_version = shared["version"]
    if write["reference_only"]:
        grant_version = shared["version"]
    row["adds"][child] = {"request": prepared["request"], "issuance_id": child, "dataset": dataset, "credentials": ids,
                          "grant_id": write["id"] if grant_version else "", "grant_version": grant_version}
    if write["id"] in state["reservations"] and write["id"] in state["grants"]:
        del state["reservations"][write["id"]]
    advance(state, effective)
    return {"outcome": "committed", "grant_version": grant_version}, True


def put_admitted_refresh_grant(state, input, prepared, clock):
    update = input["update"]
    if input["generation"] != state["generation"]:
        raise PortError("stale_writer", "stale writer generation")
    row = held(state, input["admission"])
    admission = row["admission"]
    if admission["kind"] != "refresh":
        raise PortError("conflict", "not a refresh admission")
    if row["refresh"] is not None:
        if row["refresh"]["request"] != prepared["request"]:
            raise PortError("conflict", "another grant update for this admission")
        return {"version": row["refresh"]["version"]}, False
    if not row["recovery_pending"] or update["id"] != admission["grant_id"] or update["expect"] != admission["grant_version"] or update["expect_datasets"] != admission["grant_datasets"]:
        raise PortError("conflict", "update differs from the captured grant")
    grant = state["grants"].get(update["id"])
    if grant is None or not grant["datasets"]:
        raise PortError("not_found", "grant not live")
    if grant["version"] != update["expect"] or sorted(grant["datasets"], key=str.encode) != update["expect_datasets"]:
        raise PortError("conflict", "grant changed")
    live = {record["dataset"] for record in state["records"].values()}
    if any(member not in live for member in update["expect_datasets"]):
        raise PortError("not_found", "grant member has no record")
    if state["version"] == MAX_UINT64:
        raise PortError("internal", "Repository versions exhausted")
    state["version"] += 1
    grant["value"], grant["version"] = update["value"], state["version"]
    row["refresh"] = {"request": prepared["request"], "version": state["version"]}
    return {"version": state["version"]}, True


DECISIONS = {
    "repository.allocate_admission": allocate,
    "repository.update_admission_status": update_admission_status,
    "repository.get_admission": get_admission,
    "repository.lookup_add_receipt": lookup_add_receipt,
    "repository.add_admitted": add_admitted,
    "repository.put_admitted_refresh_grant": put_admitted_refresh_grant,
}
