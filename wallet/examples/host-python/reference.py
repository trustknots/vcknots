"""The reference Repository a host selects explicitly.

A library built with the vcknots_admission_candidate tag exports
wallet_reference_call. The host opens a reference before the Wallet that
uses it, forwards every repository.* callback of that Wallet to it, and
releases it after the Wallet. A library without the entry, a released
reference and a revision the reference does not serve are refusals; nothing
falls back to the sample Repository.
"""

import ctypes as C

from repository import REPOSITORY_WIRE_VERSION, PortError, json_text, parse_json

CANDIDATE_REVISION = "2.0.0-admission.1"
# Keep these fixture codes in sync with abi.admissionErrorCodes.
CANDIDATE_ERROR_CODES = frozenset({"admission_closed", "admission_expired", "stale_writer"})


class ReferenceEntry:
    """wallet_reference_call of one loaded library. Its answers are
    Wallet-owned buffers: the entry copies each and frees it once."""

    def __init__(self, lib, slice_type):
        try:
            self.function = lib.wallet_reference_call
        except AttributeError:
            raise PortError("unavailable", "the library has no reference entry; it was not built with vcknots_admission_candidate") from None
        self.function.argtypes = [C.c_uint64, slice_type, slice_type]
        self.function.restype = slice_type
        self.lib, self.slice = lib, slice_type

    def call(self, handle, method, data):
        buffer = self.function(handle, self.slice.from_bytes(method.encode()), self.slice.from_bytes(data))
        try:
            return C.string_at(buffer.data, buffer.len)
        finally:
            self.lib.wallet_free(buffer)

    def control(self, handle, method, input, *, deadline_ms=None):
        request = {"input": input}
        if deadline_ms is not None:
            request["deadline_ms"] = deadline_ms
        return answer(method, self.call(handle, method, json_text(request).encode()))

    def open(self, version, store, clock):
        config = {"repository_version": version, "store": store, "writer_generation": 0, "clock": clock}
        return self.control(0, "reference.open", config)["reference"]

    def release(self, handle):
        self.control(handle, "reference.release", {})


def answer(method, data):
    """The output of a response that carries exactly one of output and
    error; a refusal raises PortError with its first code."""
    response = parse_json(data)
    if not isinstance(response, dict) or len(response) != 1 or not {"output", "error"} >= set(response):
        raise ValueError(f"{method} answered {data!r}, not exactly one of output and error")
    if "error" in response:
        error = PortError(response["error"]["codes"][0], response["error"].get("message", ""))
        error.codes = response["error"]["codes"]
        raise error
    return response["output"]


class ReferenceRepository:
    """The Repository port of a Wallet that forwards each repository.* call
    to one reference. At the ordinary revision the host keeps its schema
    check of every request; the candidate revision's envelope is checked by
    the reference."""

    def __init__(self, entry, handle, version, check):
        self.entry, self.handle, self.version, self.check = entry, handle, version, check

    def forward(self, method, data, cancelled):
        if self.version == REPOSITORY_WIRE_VERSION:
            document = parse_json(data)
            # Another revision is a refusal the Wallet understands; any other
            # deviation fails the schema check as on the sample path.
            if isinstance(document, dict) and document.get("repository_version") != REPOSITORY_WIRE_VERSION:
                raise PortError("schema", f"the reference serves repository_version {REPOSITORY_WIRE_VERSION}")
            self.check("repository-request", document)
        elif self.version != CANDIDATE_REVISION:
            raise PortError("unavailable", f"repository_version {self.version} is not served")
        if self.handle is None:
            raise PortError("unavailable", "the reference is released")
        return self.entry.call(self.handle, method, data)

    def call(self, method, input):
        """Sends one Repository call from the host itself."""
        request = {"repository_version": self.version, "input": input}
        return answer(method, self.forward(method, json_text(request).encode(), lambda: False))
