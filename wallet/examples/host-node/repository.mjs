import { cloneJSON, holderJSON, uint64 } from './json.mjs';
import { decode, digest, utf8 } from './bytes.mjs';
import { refuse } from './errors.mjs';

function compareIDs(a, b) {
  const left = utf8(a), right = utf8(b);
  for (let n = 0; n < Math.min(left.length, right.length); n++) {
    if (left[n] !== right[n]) return left[n] - right[n];
  }
  return left.length - right.length;
}

export function createRepository() {
  const records = new Map(), grants = new Map(), grantKeys = new Set(), ends = new Map();
  let version = 0n;
  const nextVersion = count => {
    const next = version + BigInt(count);
    if (next > 0xffffffffffffffffn) refuse('internal', 'Repository versions exhausted');
    return next;
  };
  const lookupGrant = dataset => [...grants.values()].find(g => g.datasets?.includes(dataset));
  const pendingKey = id => grantKeys.has(id) || [...ends.values()].some(end => end.holder_keys.includes(id));
  const liveKey = id => [...records.values()].some(r => r.bound_key === id) || [...grants.values()].some(g => g.key_id === id);
  function retireKey(id) {
    if (id && !liveKey(id)) grantKeys.add(id);
  }
  function retireKeys(previous) {
    for (const grant of previous) {
      retireKey(grant.key_id);
    }
  }
  function detach(grant, dataset) {
    const datasets = grant.datasets.filter(value => value !== dataset);
    grants.set(grant.id, datasets.length ? { ...grant, datasets } : { id: grant.id, version: grant.version });
  }
  return async (method, request, { signal, poll } = {}) => {
    validateRepositoryRequest(request);
    const input = request.input;
    const shape = {
      'repository.capabilities': [], 'repository.add': ['records', 'grant', 'issuance_id'],
      'repository.get': ['id'], 'repository.list': [], 'repository.put': ['record', 'expect'],
      'repository.delete': ['id', 'added_version'], 'repository.lookup_grant': ['dataset'],
      'repository.put_grant': ['id', 'expect', 'expect_datasets', 'value'],
      'repository.delete_grant': ['dataset', 'expect'], 'repository.list_grant_keys': [],
      'repository.delete_grant_key': ['id'], 'repository.put_issuance_end': ['record', 'mode', 'has_cause'],
      'repository.lookup_issuance_end': ['id'], 'repository.delete_issuance_keys': ['id', 'holder_keys', 'grant_keys'],
    }[method];
    if (!shape) refuse('unsupported');
    if (method === 'repository.delete' && input && Object.hasOwn(input, 'retire_holder_key')) {
      if (typeof input.retire_holder_key !== 'boolean') refuse('malformed', 'Invalid retire_holder_key');
      shape.push('retire_holder_key');
    }
    required(input, shape);
    for (const field of ['expect', 'added_version']) if (field in input) uint64(input[field]);
    for (const field of ['id', 'dataset']) if (field in input) idValue(input[field]);
    if (method === 'repository.add') {
      if (!Array.isArray(input.records) || typeof input.issuance_id !== 'string') refuse('malformed');
      if (input.issuance_id) idValue(input.issuance_id);
      required(input.grant, ['id', 'key_id', 'expect', 'value', 'reference_only', 'join_version'], ['value']);
      const g = input.grant;
      if (g.value !== null) bytesValue(g.value);
      uint64(g.expect); uint64(g.join_version);
      if (typeof g.reference_only !== 'boolean' || typeof g.id !== 'string' || typeof g.key_id !== 'string') refuse('malformed');
      if (g.reference_only ? !g.expect || g.value !== null || g.join_version !== 0 : g.value === null && (g.expect || g.id || g.key_id || g.join_version)) refuse('internal', 'Invalid GrantWrite');
      if (input.records.length && (g.value !== null || g.reference_only)) idValue(g.id);
      if (g.key_id) idValue(g.key_id);
    }
    if (method === 'repository.add') { for (const record of input.records) await validateRecord(record); };
    if (method === 'repository.put') await validateRecord(input.record);
    if (method === 'repository.put_issuance_end') await validateEndRequest(input);
    for (const end of ends.values()) validateEnd(end);
    const observedEnd = id => {
      const end = ends.get(id);
      return end ? { ...cloneJSON(end), new_decision: false, holder_keys: end.holder_keys.filter(key => !liveKey(key)), grant_keys: end.grant_keys.filter(key => grantKeys.has(key) && !liveKey(key)) } : null;
    };

    switch (method) {
      case 'repository.capabilities': return { repository_version: 2, retire_holder_key: true };
      case 'repository.lookup_issuance_end': {
        const end = observedEnd(input.id); return { end, ok: end !== null };
      }
      case 'repository.delete_issuance_keys': {
        canonical(input.holder_keys); canonical(input.grant_keys);
        const end = ends.get(input.id);
        if (!end) refuse('not_found');
        if (input.grant_keys.some(id => !end.grant_keys.includes(id))) refuse('conflict', 'Key outside terminal decision');
        ends.set(input.id, { ...end, holder_keys: end.holder_keys.filter(id => !input.holder_keys.includes(id)) });
        for (const id of input.grant_keys) grantKeys.delete(id);
        return {};
      }
      case 'repository.put_issuance_end': {
        const record = input.record;
        const dataset = record.Refresh?.Dataset ?? await digest(utf8(record.CredentialIdentifier ? record.CredentialIssuer + '\0' + record.CredentialIdentifier : 'batch' + record.ID));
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
        for (const grant of nextGrants.values()) used.add(grant.key_id);
        const holder = (record.BoundKeys ?? []).map(k => k.id).filter(id => !used.has(id)).sort(compareIDs);
        const end = { new_decision: false, id: record.ID, mode: input.mode, state: completed ? 'completed' : 'failed', dataset,
          credential_ids: completed ? issued.map(i => i.ID) : [], by_user: input.mode === 'fail_by_user',
          failure: completed ? 'none' : failure === 'none' ? 'observed_failure' : failure, holder_keys: holder, grant_keys: [] };
        for (const grant of previous) if (grant.key_id && !used.has(grant.key_id)) end.grant_keys.push(grant.key_id);
        end.grant_keys = [...new Set(end.grant_keys)].sort(compareIDs);
        validateEnd(end);
        for (const id of remove) records.delete(id);
        for (const [id, grant] of nextGrants) grants.set(id, grant);
        for (const id of end.grant_keys) grantKeys.add(id);
        ends.set(end.id, cloneJSON(end));
        return { end: { ...end, new_decision: true }, transition: false };
      }
      case 'repository.add': {
        const batch = await Promise.all(input.records.map(async r => [await digest(decode(r.raw ?? '')), r]));
        if (input.issuance_id && ends.has(input.issuance_id)) refuse('transition');
        if (!batch.length) return 0;
        const dataset = batch[0][1].dataset;
        if (!dataset || batch.some(([, r]) => r.dataset !== dataset)) refuse('internal', 'Add requires one non-empty Dataset');
        if (batch.some(([id]) => records.has(id)) || new Set(batch.map(([id]) => id)).size !== batch.length) refuse('conflict');
        const grant = input.grant, previous = lookupGrant(dataset), shared = grants.get(grant.id);
        const hasValue = grant.value !== null && grant.value !== undefined;
        const reference = grant.reference_only, join = uint64(grant.join_version), expect = uint64(grant.expect);
        const matches = expect === (previous?.version ?? 0n);
        if (reference && (!shared || shared.version !== expect || !shared.datasets?.includes(dataset) || (grant.key_id && grant.key_id !== shared.key_id))) refuse('conflict');
        const attaches = hasValue && matches && ((!shared && join === 0n) || (shared?.datasets?.length && join === shared.version));
        if (hasValue && join === 0n && (shared || !matches)) refuse('conflict');
        if (attaches && ((shared && shared.key_id !== grant.key_id) || (grant.key_id && pendingKey(grant.key_id)))) refuse('conflict');
        const standalone = (id, record) => record.dataset === id && !record.issuance.credential_issuer;
        const bound = new Map([...records].filter(([, r]) => r.bound_key).map(entry => [entry[1].bound_key, entry]));
        for (const [id, record] of batch) {
          if (!record.bound_key) continue;
          idValue(record.bound_key);
          if (pendingKey(record.bound_key)) refuse('conflict', 'Holder key pending deletion');
          const previousBinding = bound.get(record.bound_key);
          if (previousBinding && (input.issuance_id || batch.length !== 1 ||
              !standalone(...previousBinding) || !standalone(id, record) || record.holder_public === null ||
              holderJSON(previousBinding[1].holder_public) !== holderJSON(record.holder_public))) refuse('bound_key');
          bound.set(record.bound_key, [id, record]);
        }
        const last = nextVersion(batch.length + (attaches && !shared ? 1 : 0));
        const oldGrants = [...grants.values()];
        for (const [id, record] of batch) {
          version++;
          records.set(id, { ...cloneJSON(record), version, added_version: version });
        }
        version = last;
        if (attaches) {
          if (previous && previous.id !== grant.id) detach(previous, dataset);
          const current = shared ?? { id: grant.id, key_id: grant.key_id };
          grants.set(grant.id, { ...current, ...(!shared ? { value: grant.value, version } : {}), datasets: [...new Set([...(current.datasets ?? []), dataset])].sort(compareIDs) });
          retireKeys(oldGrants);
        }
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
        const id = await digest(decode(input.record.raw ?? '')), previous = records.get(id);
        if (!previous) refuse('not_found');
        if (previous.version !== uint64(input.expect)) refuse('conflict');
        if (previous.dataset !== input.record.dataset || previous.bound_key !== input.record.bound_key || holderJSON(previous.holder_public) !== holderJSON(input.record.holder_public)) refuse('internal', 'Put changed Dataset, BoundKey or HolderPublic');
        version = nextVersion(1);
        records.set(id, { ...cloneJSON(input.record), holder_public: cloneJSON({ holder_public: previous.holder_public }).holder_public, version, added_version: previous.added_version });
        return version;
      }
      case 'repository.delete': {
        const current = records.get(input.id);
        if (!current) refuse('not_found');
        if (current.added_version !== uint64(input.added_version)) refuse('conflict');
        records.delete(input.id);
        if (![...records.values()].some(r => r.dataset === current.dataset)) {
          const previous = [...grants.values()], grant = lookupGrant(current.dataset);
          if (grant) detach(grant, current.dataset);
          retireKeys(previous);
        }
        if (input.retire_holder_key) retireKey(current.bound_key);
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
          retireKeys(previous);
        }
        return {};
      }
      case 'repository.list_grant_keys': return [...grantKeys];
      case 'repository.delete_grant_key':
        if (!grantKeys.has(input.id)) return {};
        if (liveKey(input.id)) refuse('conflict', 'Key still referenced');
        grantKeys.delete(input.id);
        for (const end of ends.values()) end.holder_keys = end.holder_keys.filter(key => key !== input.id);
        return {};
      default: refuse('unsupported', `Unsupported repository method ${method}`);
    }
  };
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
  const fields=['Schema','ID','State','CredentialIssuer','Policy','Types','BoundKeys','NotBefore','CredentialIdentifier','Issued'];
  required(r, [...fields, ...(Object.hasOwn(r ?? {},'Refresh') ? ['Refresh'] : [])], ['Types','BoundKeys','Issued','Refresh']);
  if (r.Schema!==1) refuse('schema');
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
  required(record,['schema','version','added_version','raw','format','verification','status','dataset','bound_key','holder_public','issuance','last_presented','policy_digest'],['raw','status','holder_public']);
  if (record.holder_public !== null) {
    if (!record.bound_key) refuse('malformed', 'Holder public requires BoundKey');
    await publicKey(record.holder_public);
  }
  if (record.schema!==3) refuse('internal','Invalid record schema');
  uint64(record.version); uint64(record.added_version);
  if (record.raw!==null) bytesValue(record.raw);
  for (const field of ['format','dataset','bound_key','policy_digest','last_presented']) if (typeof record[field]!=='string') refuse('malformed','Invalid record field');
  idValue(record.dataset);
}

export function validateRepositoryRequest(request) {
  if (!request || request.repository_version !== 2) refuse('schema', 'repository_version 2 required');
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
