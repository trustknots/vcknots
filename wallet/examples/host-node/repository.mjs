import { cloneJSON, holderJSON, uint64 } from './json.mjs';
import { decode, digest, utf8 } from './bytes.mjs';
import { refuse } from './errors.mjs';

export const REPOSITORY_WIRE_VERSION = "1.0.0";
export const REPOSITORY_WIRE_CONTRACT = 'vcknots.wallet.repository';

const observations = new Set([
  'repository.capabilities', 'repository.get', 'repository.list', 'repository.lookup_grant',
  'repository.list_pending_key_deletions', 'repository.lookup_issuance_end', 'repository.lookup_key_allocation',
  'repository.key_allocation_of', 'repository.key_referenced', 'repository.list_key_releases',
]);

const grantKeyFields = ['key_id', 'client_instance_key_id'];
const keysOfGrant = grant => grantKeyFields.map(field => grant[field]).filter(Boolean);

function compareIDs(a, b) {
  const left = utf8(a), right = utf8(b);
  for (let n = 0; n < Math.min(left.length, right.length); n++) {
    if (left[n] !== right[n]) return left[n] - right[n];
  }
  return left.length - right.length;
}

export function createRepository() {
  const records = new Map(), grants = new Map(), grantKeys = new Set(), ends = new Map(), allocations = new Map();
  // retirements and histories are the Repository's member facts, kept apart
  // from the allocation rows so that every allocation answer stays as it was.
  // retirements maps a retired member of an Adopted allocation to
  // { allocation, phase }, and its phase never goes back; histories names each
  // allocation a new Prepare recorded with complete member history.
  const retirements = new Map(), histories = new Set();
  let version = 0n;
  const nextVersion = count => {
    const next = version + BigInt(count);
    if (next > 0xffffffffffffffffn) refuse('internal', 'Repository versions exhausted');
    return next;
  };
  const allocationOf = id => [...allocations.values()].find(a => a.keys?.includes(id));
  const allocationResult = (allocation, transition = false) => ({ allocation: cloneJSON(allocation), transition });
  // adoptions checks, before the write commits, that each Pending allocation of
  // an attached key has the owner and use the reference names, and returns the
  // step that adopts them with the write. attachments are [key, owner, use].
  function adoptions(attachments) {
    const adopted = [];
    for (const [id, owner, use] of attachments) {
      const allocation = id && allocationOf(id);
      if (!allocation) continue;
      if (allocation.state === 'aborted' || allocation.state === 'released') refuse('conflict', `Key ${id} belongs to an abandoned allocation`);
      // A shared grant or a re-registered holder key keeps its use, not its first owner.
      if (allocation.state === 'adopted') {
        adoptedMemberEligible(allocation, id, use);
        continue;
      }
      if (!owner || allocation.owner !== owner || allocation.spec.use !== use) refuse('conflict', `Key ${id} belongs to an allocation of another owner or use`);
      adopted.push(allocation);
    }
    return () => { for (const allocation of adopted) allocation.state = 'adopted'; };
  }
  // adoptedMemberEligible refuses a new reference of use to id, a member of
  // the Adopted allocation, unless positive facts allow it: a member with a
  // retirement fact or pending work is refused, and otherwise it needs a live
  // reference or its allocation's complete history. It reads the state the
  // write started from and never asks the Key Store.
  function adoptedMemberEligible(allocation, id, use) {
    if (allocation.spec.use !== use) refuse('conflict', `Key ${id} belongs to an allocation of another use`);
    if (retirements.has(id)) refuse('conflict', `Key ${id} of allocation ${allocation.id} is retired`);
    if (pendingKey(id)) refuse('conflict', `Key ${id} of allocation ${allocation.id} awaits retirement`);
    if (!liveKey(id) && !histories.has(allocation.id)) refuse('conflict', `Key ${id} of allocation ${allocation.id} has unproven history`);
  }
  const lookupGrant = dataset => [...grants.values()].find(g => g.datasets?.includes(dataset));
  const pendingKey = id => grantKeys.has(id) || [...ends.values()].some(end => end.holder_keys.includes(id));
  const liveKey = id => [...records.values()].some(r => r.bound_key === id) || [...grants.values()].some(g => keysOfGrant(g).includes(id));
  // retireMember is the one gate for every decision that gives a member of an
  // Adopted allocation pending work. It records the member's pending fact in
  // decided, which the request commits with its other effects, and reports
  // whether the work may be queued: never again for a member that already has
  // a fact. A key no Adopted allocation records passes.
  function retireMember(id, decided) {
    if (retirements.has(id)) return false;
    if (decided.has(id)) return true;
    const allocation = allocationOf(id);
    if (allocation?.state === 'adopted') decided.set(id, { allocation: allocation.id, phase: 'pending' });
    return true;
  }
  const commit = facts => { for (const [id, fact] of facts) retirements.set(id, fact); };
  function retireKey(id, decided) {
    if (id && !liveKey(id) && retireMember(id, decided)) grantKeys.add(id);
  }
  function retireKeys(previous, decided) {
    for (const grant of previous) for (const id of keysOfGrant(grant)) retireKey(id, decided);
  }
  // acknowledged returns the facts an acknowledgment moves to acknowledged:
  // those of each unreferenced Adopted member whose pending work, as the
  // request found it, the request removes. A member with no fact gets one;
  // work queued before member facts existed has none.
  function acknowledged(removed) {
    const facts = new Map();
    for (const id of removed) {
      const allocation = allocationOf(id);
      if (allocation?.state !== 'adopted' || liveKey(id) || retirements.get(id)?.phase === 'acknowledged') continue;
      facts.set(id, { allocation: allocation.id, phase: 'acknowledged' });
    }
    return facts;
  }
  // validateMembers refuses a path around the retirement gate in an
  // allocation with complete history, and accepts every untracked state.
  function validateMembers() {
    if (!retirements.size && !histories.size) return;
    for (const [id, fact] of retirements) {
      const allocation = allocations.get(fact.allocation);
      if (!['pending', 'acknowledged'].includes(fact.phase) || allocation?.state !== 'adopted' || !allocation.keys.includes(id)) refuse('schema', 'Member retirement names no Adopted member');
      if (liveKey(id)) refuse('schema', 'Retired member is referenced');
      if (fact.phase === 'pending' && !pendingKey(id)) refuse('schema', 'Pending member retirement has no work');
    }
    for (const id of histories) {
      const allocation = allocations.get(id);
      if (!allocation) refuse('schema', 'Member history names no allocation');
      if (allocation.state === 'adopted' && allocation.keys.some(key => !retirements.has(key) && pendingKey(key))) refuse('schema', 'Pending work of a tracked member has no retirement');
    }
  }
  function detach(grant, dataset) {
    const datasets = grant.datasets.filter(value => value !== dataset);
    grants.set(grant.id, datasets.length ? { ...grant, datasets } : { id: grant.id, version: grant.version });
  }
  const namespace = crypto.randomUUID();
  let generation = 0n, active = true;
  const guard = captured => {
    if (!active || captured.namespace !== namespace || captured.generation !== generation) refuse('unavailable', 'Repository writer is stale');
  };
  const bind = captured => (method, request, options = {}) => output(captured, method, request, options);
  const initial = Object.freeze({ namespace, generation });
  const repository = bind(initial);
  repository.sealNextWriter = (captured = initial) => {
    guard(captured);
    if (generation === 0xffffffffffffffffn) refuse('unavailable', 'Repository writer generations exhausted');
    active = false;
    return Object.freeze({ namespace, generation: ++generation });
  };
  repository.activateWriter = trusted => {
    if (generation === 0n || trusted?.namespace !== namespace || trusted?.generation !== generation) refuse('unavailable', 'Repository writer identity mismatch');
    active = true;
    return bind(Object.freeze({ namespace, generation }));
  };
  async function output(captured, method, request, { signal, poll }) {
    validateRepositoryRequest(request);
    const input = request.input;
    const shape = {
      'repository.capabilities': [], 'repository.add': ['records', 'grant', 'issuance_id'],
      'repository.get': ['id'], 'repository.list': [], 'repository.put': ['record', 'expect'],
      'repository.delete': ['id', 'added_version'], 'repository.retire_credential': ['id', 'added_version'],
      'repository.lookup_grant': ['dataset'],
      'repository.put_grant': ['id', 'expect', 'expect_datasets', 'value'],
      'repository.delete_grant': ['dataset', 'expect'], 'repository.list_pending_key_deletions': [],
      'repository.acknowledge_key_deletion': ['id'], 'repository.put_issuance_end': ['record', 'mode', 'has_cause'],
      'repository.lookup_issuance_end': ['id'], 'repository.acknowledge_issuance_key_deletions': ['id', 'holder_keys', 'grant_keys'],
      'repository.begin_key_allocation': ['id', 'owner', 'spec'], 'repository.record_allocated_keys': ['id', 'keys'],
      'repository.abort_key_allocation': ['id', 'owner'], 'repository.lookup_key_allocation': ['id'],
      'repository.key_allocation_of': ['key_id'], 'repository.key_referenced': ['key_id'],
      'repository.retire_unallocated_key': ['key_id'],
      'repository.list_key_releases': [], 'repository.acknowledge_key_release': ['id'],
    }[method];
    if (!shape) refuse('unsupported');
    if (method === 'repository.put_issuance_end' && input && Object.hasOwn(input, 'candidate_grant_keys')) {
      shape.push('candidate_grant_keys');
    }
    if (method === 'repository.put_issuance_end' && input && Object.hasOwn(input, 'candidate_key_flow')) {
      shape.push('candidate_key_flow');
    }
    required(input, shape);
    for (const field of ['expect', 'added_version']) if (field in input) uint64(input[field]);
    for (const field of ['id', 'dataset']) if (field in input) idValue(input[field]);
    if (method === 'repository.add') {
      if (!Array.isArray(input.records) || typeof input.issuance_id !== 'string') refuse('malformed');
      if (input.issuance_id) idValue(input.issuance_id);
      const g = input.grant;
      const fields = ['id', 'key_id', 'expect', 'value', 'reference_only', 'join_version'];
      if (g && Object.hasOwn(g, 'client_instance_key_id')) fields.push('client_instance_key_id');
      if (g && Object.hasOwn(g, 'key_flow')) fields.push('key_flow');
      required(g, fields, ['value']);
      if ('client_instance_key_id' in g && typeof g.client_instance_key_id !== 'string') refuse('malformed');
      if ('key_flow' in g && (typeof g.key_flow !== 'string' || !keysOfGrant(g).length)) refuse('malformed');
      if (g.key_flow) idValue(g.key_flow);
      if (g.value !== null) bytesValue(g.value);
      uint64(g.expect); uint64(g.join_version);
      if (typeof g.reference_only !== 'boolean' || typeof g.id !== 'string' || typeof g.key_id !== 'string') refuse('malformed');
      if (g.reference_only ? !g.expect || g.value !== null || g.join_version !== 0 : g.value === null && (g.expect || g.id || keysOfGrant(g).length || g.join_version)) refuse('internal', 'Invalid GrantWrite');
      if (input.records.length && (g.value !== null || g.reference_only)) idValue(g.id);
      for (const id of keysOfGrant(g)) idValue(id);
    }
    if (method === 'repository.add') { for (const record of input.records) await validateRecord(record); };
    if (method === 'repository.put') await validateRecord(input.record);
    if (method === 'repository.put_issuance_end') await validateEndRequest(input);
    const batch = method === 'repository.add' ? await Promise.all(input.records.map(async r => [await digest(decode(r.raw ?? '')), r])) : null;
    const putID = method === 'repository.put' ? await digest(decode(input.record.raw ?? '')) : null;
    const endRecord = method === 'repository.put_issuance_end' ? input.record : null;
    const endDataset = endRecord && (endRecord.Refresh?.Dataset ?? await digest(utf8(endRecord.CredentialIdentifier ? endRecord.CredentialIssuer + '\0' + endRecord.CredentialIdentifier : 'batch' + endRecord.ID)));
    if (!observations.has(method)) {
      signal?.throwIfAborted();
      guard(captured);
    }
    for (const end of ends.values()) validateEnd(end);
    validateMembers();
    const observedEnd = id => {
      const end = ends.get(id);
      return end ? { ...cloneJSON(end), new_decision: false, holder_keys: end.holder_keys.filter(key => !liveKey(key)), grant_keys: end.grant_keys.filter(key => grantKeys.has(key) && !liveKey(key)) } : null;
    };

    switch (method) {
      case 'repository.capabilities': return { contract: REPOSITORY_WIRE_CONTRACT, repository_version: REPOSITORY_WIRE_VERSION };
      case 'repository.begin_key_allocation': {
        idValue(input.owner); validateSpec(input.spec);
        const stored = allocations.get(input.id);
        if (stored) {
          if (stored.owner !== input.owner || !sameSpec(stored.spec, input.spec)) refuse('conflict', 'Allocation has another owner or Spec');
          return allocationResult(stored);
        }
        const allocation = { id: input.id, owner: input.owner, spec: cloneJSON(input.spec), state: 'pending', keys: null };
        allocations.set(input.id, allocation);
        // Only a new row has a complete member history; a replay never adds one.
        histories.add(input.id);
        return allocationResult(allocation);
      }
      case 'repository.record_allocated_keys': {
        const allocation = allocations.get(input.id);
        if (!allocation) refuse('not_found');
        if (!Array.isArray(input.keys) || input.keys.length !== allocation.spec.count || new Set(input.keys).size !== input.keys.length) refuse('malformed', 'Allocation batch differs from its Spec');
        input.keys.forEach(idValue);
        if (allocation.keys) {
          if (JSON.stringify(allocation.keys) !== JSON.stringify(input.keys)) refuse('conflict', 'Allocation recorded another batch');
          return allocationResult(allocation, allocation.state !== 'pending');
        }
        if (allocation.state !== 'pending') return allocationResult(allocation, true);
        if (input.keys.some(id => allocationOf(id) || liveKey(id) || pendingKey(id))) refuse('conflict', 'Allocated key is already held');
        allocation.keys = [...input.keys];
        return allocationResult(allocation);
      }
      case 'repository.abort_key_allocation': {
        idValue(input.owner);
        const allocation = allocations.get(input.id);
        if (!allocation) refuse('not_found');
        if (allocation.owner !== input.owner) refuse('conflict', 'Allocation has another owner');
        if (allocation.state === 'adopted') return allocationResult(allocation, true);
        if (allocation.state === 'pending') allocation.state = 'aborted';
        return allocationResult(allocation);
      }
      case 'repository.lookup_key_allocation': {
        const allocation = allocations.get(input.id);
        return { allocation: allocation ? cloneJSON(allocation) : null, ok: !!allocation };
      }
      case 'repository.list_key_releases':
        return [...allocations.values()].filter(a => a.state === 'aborted').map(a => a.id).sort(compareIDs);
      case 'repository.acknowledge_key_release': {
        idValue(input.id);
        const allocation = allocations.get(input.id);
        if (!allocation) refuse('not_found');
        if (allocation.state === 'pending' || allocation.state === 'adopted') return allocationResult(allocation, true);
        allocation.state = 'released';
        return allocationResult(allocation);
      }
      case 'repository.key_referenced':
        idValue(input.key_id);
        return { referenced: liveKey(input.key_id) || pendingKey(input.key_id) };
      case 'repository.retire_unallocated_key': {
        // One synchronous step decides and queues, so no write interleaves.
        const id = input.key_id;
        idValue(id);
        if (allocationOf(id)) refuse('conflict', 'Key belongs to an allocation');
        if (liveKey(id)) refuse('conflict', 'Key still referenced');
        // A terminal decision keeps its grant keys as history after acknowledgement.
        if ([...ends.values()].some(end => end.holder_keys.includes(id) || end.grant_keys.includes(id))) refuse('conflict', 'Key belongs to a terminal decision');
        grantKeys.add(id);
        return {};
      }
      case 'repository.key_allocation_of': {
        idValue(input.key_id);
        const allocation = allocationOf(input.key_id);
        return { allocation: allocation ? cloneJSON(allocation) : null, ok: !!allocation };
      }
      case 'repository.lookup_issuance_end': {
        const end = observedEnd(input.id); return { end, ok: end !== null };
      }
      case 'repository.acknowledge_issuance_key_deletions': {
        canonical(input.holder_keys); canonical(input.grant_keys);
        const end = ends.get(input.id);
        if (!end) refuse('not_found');
        if (input.grant_keys.some(id => !end.grant_keys.includes(id))) refuse('conflict', 'Key outside terminal decision');
        const facts = acknowledged([...end.holder_keys.filter(id => input.holder_keys.includes(id)), ...input.grant_keys.filter(id => grantKeys.has(id))]);
        ends.set(input.id, { ...end, holder_keys: end.holder_keys.filter(id => !input.holder_keys.includes(id)) });
        for (const id of input.grant_keys) grantKeys.delete(id);
        commit(facts);
        return {};
      }
      case 'repository.put_issuance_end': {
        const record = input.record;
        const dataset = endDataset;
        const existing = observedEnd(record.ID);
        if (existing) return { end: existing, transition: existing.mode !== input.mode || !existing.holder_keys.length && !existing.grant_keys.length };
        if (!['started', 'deferred'].includes(record.State) || input.mode === 'reconcile' && (record.State !== 'started' || !record.Issued?.length && !input.has_cause)) refuse('transition');
        const issued = record.Issued ?? [], remove = new Set();
        let all = issued.length > 0, failure = input.has_cause ? 'observed_failure' : 'none';
        for (const entry of issued) {
          const stored = records.get(entry.ID);
          const matches = !!stored && stored.dataset === dataset && stored.bound_key === entry.BoundKey && stored.policy_digest === entry.PolicyDigest;
          all &&= matches;
          if (input.mode !== 'reconcile' && matches) remove.add(entry.ID);
          if (input.mode === 'reconcile' && !input.has_cause && !matches && failure === 'none') failure = stored ? 'different_record' : 'missing_batch';
        }
        const completed = input.mode === 'reconcile' && all;
        const retained = [...records].filter(([id]) => !remove.has(id));
        const used = new Set(retained.map(([, r]) => r.bound_key));
        const affected = new Set([...remove].map(id => records.get(id).dataset));
        const previous = [...grants.values()], nextGrants = new Map(grants);
        for (const grant of previous) {
          const datasets = (grant.datasets ?? []).filter(d => !affected.has(d) || retained.some(([, r]) => r.dataset === d));
          if (datasets.length !== (grant.datasets ?? []).length) nextGrants.set(grant.id, datasets.length ? { ...grant, datasets } : { id: grant.id, version: grant.version });
        }
        for (const grant of nextGrants.values()) for (const id of keysOfGrant(grant)) used.add(id);
        // A decision queues or aborts only what it owns: the issuance's holder
        // allocations and the named flow's grant allocations. A key no
        // allocation records keeps the earlier ID-based path.
        const authorized = (id, owner, uses) => {
          const allocation = allocationOf(id);
          return !allocation || !!owner && allocation.owner === owner && uses.includes(allocation.spec.use);
        };
        const flowOwner = input.candidate_key_flow ? `issuance-flow/${input.candidate_key_flow}` : '';
        const candidates = completed ? [] : (input.candidate_grant_keys ?? []).filter(id => authorized(id, flowOwner, ['dpop', 'client_instance']));
        // Freed grant keys pass the retirement gate first, then holder keys.
        const decided = new Map(), freed = [];
        for (const grant of previous) for (const id of keysOfGrant(grant)) if (!used.has(id)) freed.push(id);
        for (const id of candidates) if (!used.has(id)) freed.push(id);
        const grantKeysQueued = [...new Set(freed)].filter(id => retireMember(id, decided));
        const holder = (record.BoundKeys ?? []).map(k => k.id)
          .filter(id => !used.has(id) && authorized(id, `issuance/${record.ID}`, ['credential_binding']) && retireMember(id, decided)).sort(compareIDs);
        const end = { new_decision: false, id: record.ID, mode: input.mode, state: completed ? 'completed' : 'failed', dataset,
          credential_ids: completed ? issued.map(i => i.ID) : [], by_user: input.mode === 'fail_by_user',
          failure: completed ? 'none' : failure === 'none' ? 'observed_failure' : failure, holder_keys: holder, grant_keys: grantKeysQueued.sort(compareIDs) };
        validateEnd(end);
        for (const allocation of allocations.values()) {
          if (allocation.state === 'pending' && (allocation.owner === `issuance/${record.ID}` || candidates.some(id => allocation.keys?.includes(id)))) allocation.state = 'aborted';
        }
        for (const id of remove) records.delete(id);
        for (const [id, grant] of nextGrants) grants.set(id, grant);
        for (const id of end.grant_keys) grantKeys.add(id);
        ends.set(end.id, cloneJSON(end));
        commit(decided);
        return { end: { ...end, new_decision: true }, transition: false };
      }
      case 'repository.add': {
        if (input.issuance_id && ends.has(input.issuance_id)) refuse('transition');
        if (!batch.length) return 0;
        const dataset = batch[0][1].dataset;
        if (!dataset || batch.some(([, r]) => r.dataset !== dataset)) refuse('internal', 'Add requires one non-empty Dataset');
        if (batch.some(([id]) => records.has(id)) || new Set(batch.map(([id]) => id)).size !== batch.length) refuse('conflict');
        const grant = input.grant, previous = lookupGrant(dataset), shared = grants.get(grant.id);
        const hasValue = grant.value !== null && grant.value !== undefined;
        const reference = grant.reference_only, join = uint64(grant.join_version), expect = uint64(grant.expect);
        const matches = expect === (previous?.version ?? 0n);
        if (reference && (!shared || shared.version !== expect || !shared.datasets?.includes(dataset) ||
            grantKeyFields.some(field => grant[field] && grant[field] !== shared[field]))) refuse('conflict');
        const attaches = hasValue && matches && ((!shared && join === 0n) || (shared?.datasets?.length && join === shared.version));
        if (hasValue && join === 0n && (shared || !matches)) refuse('conflict');
        if (attaches && ((shared && grantKeyFields.some(field => (shared[field] ?? '') !== (grant[field] ?? ''))) ||
            keysOfGrant(grant).some(pendingKey))) refuse('conflict');
        const standalone = (id, record) => record.dataset === id && !record.issuance.credential_issuer;
        const bound = new Map([...records].filter(([, r]) => r.bound_key).map(entry => [entry[1].bound_key, entry]));
        for (const [id, record] of batch) {
          if (!record.bound_key) continue;
          idValue(record.bound_key);
          if (pendingKey(record.bound_key)) refuse('conflict', 'Holder key pending deletion');
          const previousBinding = bound.get(record.bound_key);
          if (previousBinding && (input.issuance_id || batch.length !== 1 ||
              !standalone(...previousBinding) || !standalone(id, record) ||
              holderJSON(previousBinding[1].holder_public) !== holderJSON(record.holder_public))) refuse('bound_key');
          bound.set(record.bound_key, [id, record]);
        }
        const attachedGrant = attaches ? (shared ?? grant) : {};
        const holderOwner = input.issuance_id ? `issuance/${input.issuance_id}` : '';
        const grantOwner = grant.key_flow ? `issuance-flow/${grant.key_flow}` : '';
        const adopt = adoptions([
          ...batch.map(([, record]) => [record.bound_key, holderOwner, 'credential_binding']),
          [attachedGrant.key_id, grantOwner, 'dpop'], [attachedGrant.client_instance_key_id, grantOwner, 'client_instance'],
        ]);
        const last = nextVersion(batch.length + (attaches && !shared ? 1 : 0));
        const oldGrants = [...grants.values()], decided = new Map();
        for (const [id, record] of batch) {
          version++;
          records.set(id, { ...cloneJSON(record), version, added_version: version });
        }
        version = last;
        if (attaches) {
          if (previous && previous.id !== grant.id) detach(previous, dataset);
          const current = shared ?? { id: grant.id, key_id: grant.key_id };
          if (!shared && grant.client_instance_key_id) current.client_instance_key_id = grant.client_instance_key_id;
          grants.set(grant.id, { ...current, ...(!shared ? { value: grant.value, version } : {}), datasets: [...new Set([...(current.datasets ?? []), dataset])].sort(compareIDs) });
          retireKeys(oldGrants, decided);
        }
        adopt();
        commit(decided);
        return attaches || reference ? grants.get(grant.id).version : 0;
      }
      case 'repository.list': {
        const output = [];
        for (const record of records.values()) {
          if (poll) await poll();
          await new Promise(resolve => setTimeout(resolve, 0));
          signal?.throwIfAborted();
          output.push(cloneJSON(record));
        }
        return output;
      }
      case 'repository.get':
        if (!records.has(input.id)) refuse('not_found');
        return cloneJSON(records.get(input.id));
      case 'repository.put': {
        const id = putID, previous = records.get(id);
        if (!previous) refuse('not_found');
        if (previous.version !== uint64(input.expect)) refuse('conflict');
        if (previous.dataset !== input.record.dataset || previous.bound_key !== input.record.bound_key || holderJSON(previous.holder_public) !== holderJSON(input.record.holder_public)) refuse('internal', 'Put changed Dataset, BoundKey or HolderPublic');
        version = nextVersion(1);
        records.set(id, { ...cloneJSON(input.record), holder_public: cloneJSON({ holder_public: previous.holder_public }).holder_public, version, added_version: previous.added_version });
        return version;
      }
      case 'repository.delete':
      case 'repository.retire_credential': {
        const current = records.get(input.id);
        if (!current) refuse('not_found');
        if (current.added_version !== uint64(input.added_version)) refuse('conflict');
        records.delete(input.id);
        const decided = new Map();
        if (![...records.values()].some(r => r.dataset === current.dataset)) {
          const previous = [...grants.values()], grant = lookupGrant(current.dataset);
          if (grant) detach(grant, current.dataset);
          retireKeys(previous, decided);
        }
        if (method === 'repository.retire_credential') retireKey(current.bound_key, decided);
        commit(decided);
        return {};
      }
      case 'repository.lookup_grant': {
        const grant = lookupGrant(input.dataset);
        return { grant: grant ?? {}, ok: !!grant };
      }
      case 'repository.put_grant': {
        const members = input.expect_datasets;
        if (!input.id || !Array.isArray(members) || members.some(d => typeof d !== 'string' || !d)) refuse('malformed', 'Invalid grant ID');
        if (!input.expect || input.value == null || !members.length || members.some((d, n) => n && compareIDs(members[n - 1], d) >= 0)) refuse('internal', 'Invalid grant update');
        const grant = grants.get(input.id);
        if (!grant?.datasets?.length) refuse('not_found');
        if (grant.version !== uint64(input.expect) || JSON.stringify([...grant.datasets].sort(compareIDs)) !== JSON.stringify(members)) refuse('conflict');
        if (members.some(dataset => ![...records.values()].some(r => r.dataset === dataset))) refuse('not_found');
        version = nextVersion(1);
        grants.set(grant.id, { ...grant, value: input.value, version });
        return version;
      }
      case 'repository.delete_grant': {
        const grant = lookupGrant(input.dataset);
        if (grant) {
          if (grant.version !== uint64(input.expect)) refuse('conflict');
          const previous = [...grants.values()];
          grants.set(grant.id, { id: grant.id, version: grant.version });
          const decided = new Map();
          retireKeys(previous, decided);
          commit(decided);
        }
        return {};
      }
      case 'repository.list_pending_key_deletions': return [...grantKeys];
      case 'repository.acknowledge_key_deletion':
        if (!grantKeys.has(input.id)) return {};
        if (liveKey(input.id)) refuse('conflict', 'Key still referenced');
        {
          const facts = acknowledged([input.id]);
          grantKeys.delete(input.id);
          for (const end of ends.values()) end.holder_keys = end.holder_keys.filter(key => key !== input.id);
          commit(facts);
        }
        return {};
      default: refuse('unsupported', `Unsupported repository method ${method}`);
    }
  }
  return repository;
}

const keyUses = ['client_instance', 'credential_binding', 'dpop'];
const keyAlgorithms = ['ES256', 'ES384', 'ES512', 'EdDSA'];
function validateSpec(spec) {
  required(spec, ['algorithm', 'count', 'storage', 'use', 'user_authentication'], ['storage', 'user_authentication']);
  if (!keyAlgorithms.includes(spec.algorithm) || !Number.isSafeInteger(spec.count) || spec.count < 1 || !keyUses.includes(spec.use)) refuse('malformed', 'Invalid allocation Spec');
  for (const name of ['storage', 'user_authentication']) if (spec[name] !== null && (!Array.isArray(spec[name]) || spec[name].some(v => typeof v !== 'string'))) refuse('malformed', 'Invalid allocation Spec');
}
// sameSpec compares protection lists in order, with null and empty lists equal.
function sameSpec(a, b) {
  const list = value => JSON.stringify(value ?? []);
  return a.algorithm === b.algorithm && a.count === b.count && a.use === b.use && list(a.storage) === list(b.storage) && list(a.user_authentication) === list(b.user_authentication);
}

function required(value, fields, nullable = []) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(k => !fields.includes(k)) || fields.some(k => !Object.hasOwn(value, k) || value[k] === null && !nullable.includes(k))) refuse('malformed', 'Missing or unknown repository member');
}
function idValue(id) { if (typeof id !== 'string' || !id.isWellFormed() || !utf8(id).length || utf8(id).length > 32768) refuse('malformed', 'Invalid ID'); }
function canonical(ids) { if (!Array.isArray(ids)) refuse('malformed'); for (let n=0;n<ids.length;n++) { idValue(ids[n]); if (n && compareIDs(ids[n-1],ids[n]) >= 0) refuse('malformed', 'Noncanonical keys'); } }
function validateEnd(end) {
  required(end, ['new_decision','id','mode','state','dataset','credential_ids','by_user','failure','holder_keys','grant_keys']);
  idValue(end.id); idValue(end.dataset); canonical(end.holder_keys); canonical(end.grant_keys);
  if (typeof end.new_decision !== 'boolean' || typeof end.by_user !== 'boolean' || !['reconcile','fail','fail_by_user'].includes(end.mode) || end.by_user !== (end.mode==='fail_by_user') || !Array.isArray(end.credential_ids) || new Set(end.credential_ids).size !== end.credential_ids.length) refuse('schema', 'Invalid terminal facts');
  end.credential_ids.forEach(idValue);
  if (end.state==='completed' ? end.mode!=='reconcile' || !end.credential_ids.length || end.failure!=='none' : end.state!=='failed' || end.credential_ids.length || !['missing_batch','different_record','observed_failure'].includes(end.failure) || end.mode!=='reconcile' && end.failure!=='observed_failure') refuse('schema', 'Invalid terminal result');
}
async function validateEndRequest(input) {
  if (typeof input.has_cause !== 'boolean' || !['reconcile','fail','fail_by_user'].includes(input.mode) || input.mode!=='reconcile' && !input.has_cause) refuse('malformed');
  const r=input.record;
  if (Object.hasOwn(input, 'candidate_key_flow')) {
    idValue(input.candidate_key_flow);
    if (!input.candidate_grant_keys?.length) refuse('issuance_malformed', 'Candidate key flow without candidate keys');
  }
  if (Object.hasOwn(input, 'candidate_grant_keys')) {
    canonical(input.candidate_grant_keys);
    if (input.candidate_grant_keys.length && (input.mode !== 'reconcile' || r?.Refresh || input.candidate_grant_keys.length > 2)) refuse('issuance_malformed', 'Unexpected candidate grant keys');
  }
  const fields=['version','ID','State','CredentialIssuer','Policy','Types','BoundKeys','NotBefore','CredentialIdentifier','Issued'];
  required(r, [...fields, ...(Object.hasOwn(r ?? {},'Refresh') ? ['Refresh'] : [])], ['Types','BoundKeys','Issued','Refresh']);
  if (r.version!=='1.0.0') refuse('schema');
  idValue(r.ID); if (r.ID.includes('\0') || typeof r.CredentialIssuer!=='string' || !r.CredentialIssuer || r.CredentialIssuer.includes('\0') || typeof r.CredentialIdentifier!=='string' || !['started','deferred','completed','failed'].includes(r.State)) refuse('issuance_malformed');
  for (const name of ['Types','BoundKeys','Issued']) if (r[name]!==null && !Array.isArray(r[name])) refuse('issuance_malformed');
  const issued=r.Issued ?? [], bound=r.BoundKeys ?? [];
  if (new Set(issued.map(i=>i.ID)).size!==issued.length || new Set(bound.map(k=>k.id)).size!==bound.length || (r.State==='completed' && !issued.length) || ['deferred','failed'].includes(r.State) && issued.length || !issued.length && r.CredentialIdentifier) refuse('issuance_malformed');
  const p=r.Policy;
  required(p,['Formats','Issuers','DIDMethods','SigningAlgorithms','RequireKeyBinding','Status','ClockSkew'],['Formats','Issuers','DIDMethods','SigningAlgorithms']);
  required(p.Status,['RequireReference','RefuseUnchecked']);
  if (uint64(p.ClockSkew) > 0x7fffffffffffffffn) refuse('malformed', 'ClockSkew exceeds int64');
  if (typeof p.RequireKeyBinding!=='boolean' || typeof p.Status.RequireReference!=='boolean' || typeof p.Status.RefuseUnchecked!=='boolean') refuse('issuance_malformed');
  for (const name of ['Formats','DIDMethods','SigningAlgorithms','Types']) { const values=name==='Types'?r.Types:p[name]; if (values!==null && (!Array.isArray(values) || values.some(v=>typeof v!=='string'))) refuse('issuance_malformed'); }
  if (p.Issuers!==null && !Array.isArray(p.Issuers)) refuse('issuance_malformed');
  const rules=p.Issuers?.map(rule=>{
    required(rule,['CredentialIssuer','KeyResolution','Binding','Mapped'],['Mapped']);
    if (typeof rule.CredentialIssuer!=='string' || typeof rule.KeyResolution!=='string' || !['x5c','jwt-vc-issuer','did','federation'].includes(rule.KeyResolution) && !(rule.KeyResolution.startsWith('host:') && rule.KeyResolution.length>5) || !['none','san','mapping'].includes(rule.Binding) || rule.Binding==='san' && rule.KeyResolution!=='x5c' || rule.Binding==='mapping' && !rule.Mapped?.length || rule.KeyResolution==='did' && !p.DIDMethods?.length || rule.Mapped!==null && (!Array.isArray(rule.Mapped) || rule.Mapped.some(v=>typeof v!=='string'))) refuse('issuance_malformed');
    return {CredentialIssuer:rule.CredentialIssuer,KeyResolution:rule.KeyResolution,Binding:rule.Binding,Mapped:rule.Mapped};
  }) ?? null;
  if (rules && new Set(rules.map(rule=>rule.CredentialIssuer)).size!==rules.length) refuse('issuance_malformed');
  const policy={Formats:p.Formats,Issuers:rules,DIDMethods:p.DIDMethods,SigningAlgorithms:p.SigningAlgorithms,RequireKeyBinding:p.RequireKeyBinding,Status:{RequireReference:p.Status.RequireReference,RefuseUnchecked:p.Status.RefuseUnchecked},ClockSkew:p.ClockSkew};
  const encoded=JSON.stringify(policy).replace(/[<>&\u2028\u2029]/g,c=>'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0'));
  const policyDigest=await digest(utf8(encoded));
  for (const ref of bound) {
    required(ref,['id','public','algorithm']); idValue(ref.id);
    await publicKey(ref.public, 'issuance_malformed');
  }
  const fraction=typeof r.NotBefore==='string' ? r.NotBefore.match(/\.(\d+)/)?.[1] ?? '' : '';
  const notBefore=Date.parse(r.NotBefore);
  const zeroTime=notBefore===Date.parse('0001-01-01T00:00:00Z') && !/[1-9]/.test(fraction);
  if (!Number.isFinite(notBefore) || (r.State==='deferred') === zeroTime) refuse('issuance_malformed');
  if (r.Refresh!==undefined && r.Refresh!==null) { required(r.Refresh,['GrantID','ConfigurationID','Dataset','Version']); idValue(r.Refresh.GrantID); idValue(r.Refresh.Dataset); uint64(r.Refresh.Version); if (!r.Refresh.Version || typeof r.Refresh.ConfigurationID!=='string') refuse('issuance_malformed'); }
  const issuedKeys=new Set();
  for (const entry of issued) { required(entry,['ID','BoundKey','PolicyDigest']); idValue(entry.ID); if (typeof entry.BoundKey!=='string' || entry.PolicyDigest!==policyDigest || (bound.length ? !bound.some(k=>k.id===entry.BoundKey) : entry.BoundKey!=='')) refuse('issuance_malformed'); if (entry.BoundKey && issuedKeys.has(entry.BoundKey)) refuse('bound_key'); if (entry.BoundKey) issuedKeys.add(entry.BoundKey); }

}

function bytesValue(value) {
  if (typeof value!=='string' || value.replace(/[\r\n]/g,'').length%4!==0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value.replace(/[\r\n]/g,''))) refuse('malformed','Invalid base64 bytes');
  decode(value);
}
async function validateRecord(record) {
  required(record,['schema_version','version','added_version','raw','format','verification','status','dataset','bound_key','holder_public','issuance','last_presentation_prepared_at','policy_digest'],['raw','status','holder_public']);
  if (record.holder_public !== null) {
    if (!record.bound_key) refuse('malformed', 'Holder public requires BoundKey');
    await publicKey(record.holder_public);
  }
  if (record.schema_version!=='1.0.0') refuse('internal','Invalid record schema');
  uint64(record.version); uint64(record.added_version);
  if (record.raw!==null) bytesValue(record.raw);
  for (const field of ['format','dataset','bound_key','policy_digest','last_presentation_prepared_at']) if (typeof record[field]!=='string') refuse('malformed','Invalid record field');
  idValue(record.dataset);
}

export function validateRepositoryRequest(request) {
  if (!request || request.repository_version !== REPOSITORY_WIRE_VERSION) refuse('schema', `repository_version ${REPOSITORY_WIRE_VERSION} required`);
  required(request, ['repository_version','input', ...(Object.hasOwn(request,'deadline_ms') ? ['deadline_ms'] : [])]);
}

async function publicKey(k, code = 'malformed') {

    if (!k || typeof k!=='object' || ['d','p','q','dp','dq','qi','oth','k'].some(name=>Object.hasOwn(k,name))) refuse(code);
    let jwk,algorithm;
    if (k.kty==='EC' && ['P-256','P-384','P-521'].includes(k.crv)) { jwk={kty:k.kty,crv:k.crv,x:k.x,y:k.y}; algorithm={name:'ECDSA',namedCurve:k.crv}; }
    else if (k.kty==='OKP' && k.crv==='Ed25519') { jwk={kty:k.kty,crv:k.crv,x:k.x}; algorithm='Ed25519'; }
    else if (k.kty==='RSA') { jwk={kty:k.kty,n:k.n,e:k.e}; algorithm={name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'}; }
    else refuse(code);
    try { const imported=await crypto.subtle.importKey('jwk',jwk,algorithm,true,['verify']); if (k.kty==='RSA' && imported.algorithm.modulusLength<2048) refuse(code); } catch(error) { refuse(code,`Invalid bound public key: ${error}`); }
}
