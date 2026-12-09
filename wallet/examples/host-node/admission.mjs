// Candidate admission transitions for an isolated test host.
//
// Nothing in the shipped host dispatch or capability report reaches this
// module. A test constructs the host with the candidate revision its fixture
// names. The state is host-owned and minimal: admission rows, creation memos,
// reservations, grants, record IDs, terminal issuance IDs and the store
// version. Holder keys, grant keys and key allocations stay with repository.mjs.
//
// Every await happens while the request is validated. After the last await the
// host decides and applies synchronously; only a decision that uses time
// samples the clock, inside that step. A decision returns
// its output and, separately, the next state; a refusal returns no state.

import { parseJSON, uint64 } from './json.mjs';
import { decode, digest, encode, utf8 } from './bytes.mjs';
import { refuse } from './errors.mjs';

const MAX_UINT64 = 0xffffffffffffffffn;
const SECOND = 1_000_000_000n;
const DEFAULT_LIFETIME = 30n * 24n * 3600n * SECOND;
const MAX_LIFETIME = 365n * 24n * 3600n * SECOND;
// Go's zero time is its unobservable clock sample.
const GO_ZERO = -62135596800n * 1_000_000_000n;
const INSTANT = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z$/;

const METHODS = {
  'repository.allocate_admission': ['request', 'policy', 'generation'],
  'repository.update_admission_status': ['admission', 'generation'],
  'repository.get_admission': ['admission'],
  'repository.lookup_add_receipt': ['admission', 'issuance_id'],
  'repository.add_admitted': ['admission', 'issuance_id', 'records', 'grant', 'generation'],
  'repository.put_admitted_refresh_grant': ['admission', 'update', 'generation'],
};

const floorDiv = (a, b) => (a % b < 0n ? a / b - 1n : a / b);

export function parseInstant(value) {
  const match = typeof value === 'string' && INSTANT.exec(value);
  if (!match) refuse('malformed', 'Instant is not canonical UTC RFC 3339');
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number);
  const moment = new Date(0);
  moment.setUTCFullYear(year, month - 1, day);
  moment.setUTCHours(hour, minute, second, 0);
  const nanos = BigInt(moment.getTime()) * 1_000_000n + BigInt((match[7] ?? '').padEnd(9, '0'));
  if (!representable(nanos) || formatInstant(nanos) !== value) refuse('malformed', 'Instant is not canonical UTC RFC 3339');
  return nanos;
}

export function formatInstant(nanos) {
  const rest = nanos - floorDiv(nanos, SECOND) * SECOND;
  const moment = new Date(Number(floorDiv(nanos, SECOND)) * 1000);
  const pad = (n, width = 2) => String(n).padStart(width, '0');
  const text = `${pad(moment.getUTCFullYear(), 4)}-${pad(moment.getUTCMonth() + 1)}-${pad(moment.getUTCDate())}T${pad(moment.getUTCHours())}:${pad(moment.getUTCMinutes())}:${pad(moment.getUTCSeconds())}`;
  return text + (rest ? '.' + String(rest).padStart(9, '0').replace(/0+$/, '') : '') + 'Z';
}

function representable(nanos) {
  const seconds = floorDiv(nanos, SECOND);
  if (seconds < -62135596800n || seconds > 253402300799n) return false; // 0001-01-01 .. 9999-12-31
  return true;
}

// Sorted-key JSON with ASCII escapes, as admission.py writes it with json_text.
function canonicalJSON(value) {
  const ascii = text => text.replace(/[\u007f-￿]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
  if (typeof value === 'bigint') return value.toString();
  if (Array.isArray(value)) return '[' + value.map(canonicalJSON).join(',') + ']';
  if (JSON.isRawJSON(value)) return value.rawJSON;
  if (value && typeof value === 'object') return '{' + Object.keys(value).sort(compareIDs).map(name => ascii(JSON.stringify(name)) + ':' + canonicalJSON(value[name])).join(',') + '}';
  return ascii(JSON.stringify(value));
}

const canonicalDigest = async value => encode(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(canonicalJSON(value)))));

function compareIDs(a, b) {
  const left = utf8(a), right = utf8(b);
  for (let n = 0; n < Math.min(left.length, right.length); n++) if (left[n] !== right[n]) return left[n] - right[n];
  return left.length - right.length;
}

// parseRequest parses one request text with the hosts' JSON parser. Typed
// numbers must be canonical integers and become BigInt, so every uint64 stays
// exact; numbers inside holder_public keep their exact token.
const strictInteger = source => {
  if (!/^(-?[1-9][0-9]*|0)$/.test(source)) refuse('malformed', 'Noncanonical integer');
  return BigInt(source);
};

export function parseRequest(text) {
  try {
    return parseJSON(text, strictInteger);
  } catch (error) {
    if (error instanceof SyntaxError) refuse('malformed', `Invalid JSON: ${error.message}`);
    throw error;
  }
}

function required(value, fields, nullable = []) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) refuse('malformed', 'Expected an object');
  const names = Object.keys(value);
  if (names.length !== fields.length || fields.some(f => !Object.hasOwn(value, f) || value[f] === null && !nullable.includes(f))) refuse('malformed', 'Missing or unknown repository member');
}
function uint(value) {
  if (typeof value !== 'bigint') refuse('malformed', 'Invalid uint64');
  return uint64(value);
}
function idValue(id) {
  if (typeof id !== 'string' || !id.isWellFormed() || !utf8(id).length || utf8(id).length > 32768) refuse('malformed', 'Invalid ID');
}
function bytesValue(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.length % 4) refuse('malformed', 'Invalid base64 bytes');
  try { decode(value); } catch { refuse('malformed', 'Invalid base64 bytes'); }
}
function namespaceValue(value) {
  if (typeof value !== 'string' || !/^[0-9a-f]{32}$/.test(value)) refuse('malformed', 'Namespace requires 32 lowercase hex characters');
}
function refValue(ref) {
  required(ref, ['namespace', 'id']);
  namespaceValue(ref.namespace);
  const match = typeof ref.id === 'string' && /^a\/([1-9][0-9]*)$/.exec(ref.id);
  if (!match || BigInt(match[1]) > MAX_UINT64) refuse('malformed', 'Invalid admission ID');
}
function creationValue(request) {
  required(request, ['namespace', 'retry_id', 'not_after', 'kind', 'dataset']);
  namespaceValue(request.namespace);
  const retry = request.retry_id;
  if (typeof retry !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(retry) || !/[AEIMQUYcgkosw048]$/.test(retry)) refuse('malformed', 'RetryID requires 32 bytes as unpadded base64url');
  parseInstant(request.not_after);
  if (request.kind === 'initial') { if (request.dataset !== '') refuse('malformed', 'Initial creation names a Dataset'); }
  else if (request.kind === 'refresh') idValue(request.dataset);
  else refuse('malformed', 'Unknown admission kind');
}
function lifetimeValue(policy) {
  required(policy, ['lifetime']);
  const lifetime = policy.lifetime;
  if (typeof lifetime !== 'bigint' || lifetime < 0n || lifetime > MAX_LIFETIME) refuse('malformed', 'Admission lifetime outside [0, 365 days]');
  return lifetime || DEFAULT_LIFETIME;
}
const recordFields = ['schema_version', 'version', 'added_version', 'raw', 'format', 'verification', 'status', 'dataset', 'bound_key', 'holder_public', 'issuance', 'last_presentation_prepared_at', 'policy_digest'];
function recordValue(record) {
  required(record, recordFields, ['status', 'holder_public']);
  if (record.schema_version !== '1.0.0') refuse('internal', 'Invalid record schema');
  uint(record.version); uint(record.added_version); bytesValue(record.raw);
  for (const field of ['format', 'dataset', 'bound_key', 'policy_digest', 'last_presentation_prepared_at']) if (typeof record[field] !== 'string') refuse('malformed', 'Invalid record field');
  if (record.holder_public !== null && (!record.bound_key || typeof record.holder_public !== 'object' || typeof record.holder_public.kty !== 'string')) refuse('malformed', 'Holder public requires BoundKey and a JWK');
  if (record.bound_key) idValue(record.bound_key);
  idValue(record.dataset);
}
function grantWriteValue(records, write) {
  const fields = ['id', 'key_id', 'expect', 'value', 'reference_only', 'join_version'];
  if (write && typeof write === 'object') for (const field of ['client_instance_key_id', 'key_flow']) if (Object.hasOwn(write, field)) fields.push(field);
  required(write, fields, ['value']);
  uint(write.expect); uint(write.join_version);
  if (write.value !== null) bytesValue(write.value);
  if (typeof write.reference_only !== 'boolean' || ['id', 'key_id', 'client_instance_key_id', 'key_flow'].some(f => f in write && typeof write[f] !== 'string')) refuse('malformed', 'Invalid GrantWrite');
  const keys = [write.key_id, write.client_instance_key_id].filter(Boolean);
  if (write.reference_only) {
    if (!write.expect || write.value !== null || write.join_version) refuse('malformed', 'Invalid reference-only grant');
  } else if (write.value === null && (write.expect || write.id || keys.length || write.key_flow || write.join_version)) refuse('malformed', 'Grant metadata requires a value');
  if (!records.length) return;
  if (write.key_flow) { if (!keys.length) refuse('malformed', 'Grant key flow without grant keys'); idValue(write.key_flow); }
  keys.forEach(idValue);
  if (write.value !== null || write.reference_only) idValue(write.id);
}
function updateValue(update) {
  required(update, ['id', 'expect', 'expect_datasets', 'value']);
  idValue(update.id); uint(update.expect); bytesValue(update.value);
  const members = update.expect_datasets;
  if (!Array.isArray(members)) refuse('malformed', 'Invalid membership');
  members.forEach(idValue);
  if (!update.expect || !members.length || members.some((m, n) => n && compareIDs(members[n - 1], m) >= 0)) refuse('malformed', 'Grant update requires a version and canonical complete membership');
}

// validateInput checks one request's shape before stored state is read and
// returns what the decision needs. It holds every await of a call.
async function validateInput(method, input) {
  required(input, METHODS[method]);
  if ('generation' in input) uint(input.generation);
  if ('admission' in input) refValue(input.admission);
  if ('issuance_id' in input) idValue(input.issuance_id);
  const prepared = {};
  if (method === 'repository.allocate_admission') {
    creationValue(input.request);
    prepared.lifetime = lifetimeValue(input.policy);
  } else if (method === 'repository.add_admitted') {
    const records = input.records;
    if (!Array.isArray(records)) refuse('malformed', 'Invalid records');
    records.forEach(recordValue);
    if (records.some(r => r.dataset !== records[0].dataset)) refuse('malformed', 'Add requires one non-empty Dataset');
    grantWriteValue(records, input.grant);
    prepared.ids = await Promise.all(records.map(r => digest(decode(r.raw))));
    prepared.request = await canonicalDigest({
      admission: input.admission, issuance_id: input.issuance_id, grant: input.grant,
      // Keep the recorded receipt digest independent of the wire field rename.
      records: records.map(({ version, added_version, last_presentation_prepared_at, ...rest }) => ({
        ...rest, last_presented: last_presentation_prepared_at,
      })),
    });
  } else if (method === 'repository.put_admitted_refresh_grant') {
    updateValue(input.update);
    prepared.request = await canonicalDigest(input.update);
  }
  return prepared;
}

// createAdmissionHost returns one isolated candidate Repository host over a
// copy of state. clock returns nanoseconds as BigInt, or null when unavailable.
export function createAdmissionHost(initial, version, clock) {
  let state = structuredClone(initial);
  async function output(method, text, signal) {
    const request = parseRequest(text);
    if (!request || typeof request !== 'object' || request.repository_version !== version) refuse('schema', `repository_version ${version} required`);
    required(request, ['repository_version', 'input', ...(Object.hasOwn(request, 'deadline_ms') ? ['deadline_ms'] : [])]);
    if (!Object.hasOwn(METHODS, method)) refuse('unsupported');
    const prepared = await validateInput(method, request.input);
    // No await below: the check and the write happen in one synchronous step.
    if (signal?.aborted) refuse('call_cancelled', 'Repository call cancelled');
    const [result, next] = decide(method, state, request.input, prepared, clock);
    if (next) state = next;
    return result;
  }
  return {
    // handle returns the response text for one request text.
    async handle(method, text, { signal } = {}) {
      try {
        return wireJSON({ output: await output(method, text, signal) });
      } catch (error) {
        if (!error.abiCode) throw error;
        return wireJSON({ error: { codes: [error.abiCode], message: error.message } });
      }
    },
    state: () => structuredClone(state),
  };
}

export const wireJSON = value => JSON.stringify(value, (_, item) => typeof item === 'bigint' ? JSON.rawJSON(item.toString()) : item);

// decide returns [output, next state or null] without changing state. Only a
// decision that uses time calls clock, once.
export function decide(method, state, input, prepared, clock) {
  const draft = structuredClone(state);
  const [result, changed] = decisions[method](draft, input, prepared, clock);
  return [structuredClone(result), changed ? draft : null];
}

function openTxn(state, generation, clock) {
  if (generation !== state.generation) refuse('stale_writer', 'Stale writer generation');
  const sample = clock();
  if (typeof sample !== 'bigint' || sample === GO_ZERO || !representable(sample)) refuse('unavailable', 'Clock sample unavailable');
  const high = state.high_time === null ? null : parseInstant(state.high_time);
  return high === null || sample > high ? sample : high;
}
function held(state, ref) {
  const row = Object.hasOwn(state.admissions, ref.id) ? state.admissions[ref.id] : undefined;
  if (ref.namespace !== state.namespace || !row) refuse('admission_closed', 'Admission closed');
  return row;
}
function advance(state, effective) {
  if (state.high_time !== null && effective <= parseInstant(state.high_time)) return false;
  state.high_time = formatInstant(effective);
  return true;
}
// observe commits a first expiry; an active row records the time advance.
function observe(state, row, effective) {
  let changed = false;
  if (row.status === 'active') {
    if (effective >= parseInstant(row.admission.deadline)) { row.status = 'expired'; changed = true; }
    changed = advance(state, effective) || changed;
  }
  return [{ admission: row.admission, status: row.status }, changed];
}
const grantOf = (state, dataset) => Object.entries(state.grants).find(([, g]) => g.datasets.includes(dataset)) ?? [null, null];
const same = (a, b) => canonicalJSON(a) === canonicalJSON(b);
const has = (object, name) => Object.hasOwn(object, name);

function allocate(state, input, prepared, clock) {
  const request = input.request;
  const effective = openTxn(state, input.generation, clock);
  if (request.namespace !== state.namespace) refuse('admission_closed', 'Foreign namespace');
  if (has(state.creations, request.retry_id)) {
    const memo = state.creations[request.retry_id];
    if (!same(memo.request, request)) refuse('conflict', 'RetryID names another creation request');
    const [result, changed] = observe(state, state.admissions[memo.admission], effective);
    return [{ result, creation: 'replayed' }, changed];
  }
  const notAfter = parseInstant(request.not_after);
  if (effective >= notAfter) refuse('admission_closed', 'Creation window closed');
  const deadline = effective + prepared.lifetime;
  if (!representable(deadline)) refuse('unavailable', 'Admission deadline is not representable');
  if (notAfter > deadline) refuse('credential_malformed', 'Creation NotAfter exceeds the current lifetime');
  const admission = {
    ref: null, origin: formatInstant(effective), deadline: formatInstant(deadline), kind: request.kind,
    grant_id: '', grant_version: 0n, grant_datasets: [], dataset: request.dataset, generation: state.generation,
  };
  if (request.kind === 'refresh') {
    const [grantID, grant] = grantOf(state, request.dataset);
    if (!grant) refuse('not_found', 'No live grant for the Dataset');
    Object.assign(admission, { grant_id: grantID, grant_version: grant.version, grant_datasets: [...grant.datasets].sort(compareIDs) });
  }
  const taken = new Set([...Object.keys(state.grants), ...state.ends, ...Object.keys(state.admissions), ...Object.keys(state.reservations)]);
  let sequence = state.allocator, admissionID, grantID;
  for (;;) {
    if (sequence === MAX_UINT64) refuse('unavailable', 'Admission sequence exhausted');
    sequence++;
    admissionID = `a/${sequence}`; grantID = `${state.namespace}/g/${sequence}`;
    if (!taken.has(admissionID) && !taken.has(grantID)) break;
  }
  if (request.kind === 'initial') {
    if (state.version === MAX_UINT64) refuse('unavailable', 'Repository versions exhausted');
    state.version++;
    admission.grant_id = grantID;
    state.reservations[grantID] = { admission: admissionID, version: state.version };
  }
  admission.ref = { namespace: state.namespace, id: admissionID };
  state.allocator = sequence;
  state.creations[request.retry_id] = { request, admission: admissionID };
  state.admissions[admissionID] = { admission, status: 'active', recovery_pending: true, refresh: null, adds: {} };
  advance(state, effective);
  return [{ result: { admission, status: 'active' }, creation: 'created' }, true];
}

function updateAdmissionStatus(state, input, prepared, clock) {
  const effective = openTxn(state, input.generation, clock);
  const [result, changed] = observe(state, held(state, input.admission), effective);
  return [{ result }, changed];
}

function getAdmission(state, input) {
  const row = held(state, input.admission);
  return [{ admission: row.admission, status: row.status, recovery_pending: row.recovery_pending }, false];
}

function lookupAddReceipt(state, input) {
  const adds = held(state, input.admission).adds;
  const receipt = has(adds, input.issuance_id) ? adds[input.issuance_id] : null;
  return [{ receipt, ok: receipt !== null }, false];
}

function ownWrite(state, row, dataset, write) {
  const admission = row.admission;
  if (admission.kind === 'refresh') {
    const refresh = row.refresh;
    if (!refresh || dataset !== admission.dataset || write.value !== null ||
      write.reference_only && (write.id !== admission.grant_id || write.expect !== refresh.version)) refuse('conflict', 'Write outside the refresh admission');
    return;
  }
  if (write.value === null && !write.reference_only) return;
  if (write.reference_only || write.id !== admission.grant_id) refuse('conflict', "Write outside the admission's grant");
  const grant = has(state.grants, write.id) ? state.grants[write.id] : null;
  if (!grant && has(state.reservations, write.id)) {
    if (write.join_version) refuse('conflict', 'A reserved grant has no version to join');
  } else if (!grant || !grant.datasets.length) refuse('conflict', "The admission's grant is not live");
}

function addAdmitted(state, input, prepared, clock) {
  const { records, grant: write, issuance_id: child, admission: ref } = input;
  if (!records.length) {
    if (state.ends.includes(child)) refuse('transition', 'Issuance already ended');
    return [{ outcome: 'committed', grant_version: 0n }, false];
  }
  const effective = openTxn(state, input.generation, clock);
  if (state.ends.includes(child)) refuse('transition', 'Issuance already ended');
  const row = held(state, ref);
  if (has(row.adds, child)) {
    const previous = row.adds[child];
    if (previous.request !== prepared.request) refuse('conflict', 'Another Add request for this issuance');
    return [{ outcome: 'replayed', grant_version: previous.grant_version }, false];
  }
  const dataset = records[0].dataset;
  ownWrite(state, row, dataset, write);
  const [result, changed] = observe(state, row, effective);
  if (result.status === 'expired') return [{ outcome: 'expired', grant_version: 0n }, changed];
  const ids = prepared.ids;
  if (new Set(ids).size !== ids.length || ids.some(id => has(state.records, id))) refuse('conflict', 'Record already stored');
  const [previousID, previous] = grantOf(state, dataset);
  let shared = write.id && has(state.grants, write.id) ? state.grants[write.id] : null;
  const matches = write.expect === (previous ? previous.version : 0n);
  if (write.reference_only && (!shared || shared.version !== write.expect || !shared.datasets.includes(dataset))) refuse('conflict', 'Reference-only grant differs');
  const hasValue = write.value !== null;
  const attaches = hasValue && matches && (!shared && !write.join_version || shared && shared.datasets.length > 0 && write.join_version === shared.version);
  if (hasValue && !write.join_version && (shared || !matches)) refuse('conflict', 'Grant expectation differs');
  const count = BigInt(records.length) + (attaches && !shared ? 1n : 0n);
  if (state.version > MAX_UINT64 - count) refuse('internal', 'Repository versions exhausted');
  ids.forEach((id, n) => { state.records[id] = { dataset, version: state.version + BigInt(n + 1) }; });
  state.version += count;
  let grantVersion = 0n;
  if (attaches) {
    if (previous && previousID !== write.id) previous.datasets = previous.datasets.filter(d => d !== dataset);
    if (!shared) shared = state.grants[write.id] = { datasets: [], value: write.value, version: state.version };
    if (!shared.datasets.includes(dataset)) shared.datasets = [...shared.datasets, dataset].sort(compareIDs);
    grantVersion = shared.version;
  }
  if (write.reference_only) grantVersion = shared.version;
  row.adds[child] = { request: prepared.request, issuance_id: child, dataset, credentials: ids, grant_id: grantVersion ? write.id : '', grant_version: grantVersion };
  if (has(state.reservations, write.id) && has(state.grants, write.id)) delete state.reservations[write.id];
  advance(state, effective);
  return [{ outcome: 'committed', grant_version: grantVersion }, true];
}

function putAdmittedRefreshGrant(state, input, prepared) {
  const update = input.update;
  if (input.generation !== state.generation) refuse('stale_writer', 'Stale writer generation');
  const row = held(state, input.admission);
  const admission = row.admission;
  if (admission.kind !== 'refresh') refuse('conflict', 'Not a refresh admission');
  if (row.refresh) {
    if (row.refresh.request !== prepared.request) refuse('conflict', 'Another grant update for this admission');
    return [{ version: row.refresh.version }, false];
  }
  if (!row.recovery_pending || update.id !== admission.grant_id || update.expect !== admission.grant_version || !same(update.expect_datasets, admission.grant_datasets)) refuse('conflict', 'Update differs from the captured grant');
  const grant = has(state.grants, update.id) ? state.grants[update.id] : null;
  if (!grant || !grant.datasets.length) refuse('not_found', 'Grant not live');
  if (grant.version !== update.expect || !same([...grant.datasets].sort(compareIDs), update.expect_datasets)) refuse('conflict', 'Grant changed');
  const live = new Set(Object.values(state.records).map(r => r.dataset));
  if (update.expect_datasets.some(member => !live.has(member))) refuse('not_found', 'Grant member has no record');
  if (state.version === MAX_UINT64) refuse('internal', 'Repository versions exhausted');
  state.version++;
  grant.value = update.value; grant.version = state.version;
  row.refresh = { request: prepared.request, version: state.version };
  return [{ version: state.version }, true];
}

const decisions = {
  'repository.allocate_admission': allocate,
  'repository.update_admission_status': updateAdmissionStatus,
  'repository.get_admission': getAdmission,
  'repository.lookup_add_receipt': lookupAddReceipt,
  'repository.add_admitted': addAdmitted,
  'repository.put_admitted_refresh_grant': putAdmittedRefreshGrant,
};
