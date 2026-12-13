import { REPOSITORY_WIRE_VERSION } from './repository.mjs';
import { assert, createHost, typeURI } from './host.mjs';
import { decode } from './bytes.mjs';
import { instantiateWallet } from './transport.mjs';

export async function scenario(bytes, wasi, origin, fixture) {
  const host = createHost(origin, fixture);
  const large = await host.invoke('http/http.round_trip', { input: { method: 'GET', url: typeURI } });
  assert(!large.error && JSON.parse(new TextDecoder().decode(decode(large.output.body))).padding.length === 180000, 'HTTP body above 128 KB changed');
  const httpBaseline = host.calls['http.round_trip'];
  const transport = await instantiateWallet(bytes, wasi, host.invoke);
  async function call(ref, op, input = {}) {
    const response = await transport.call(ref, op, input);
    if (response.error) throw Object.assign(new Error(`${op}: ${response.error.message}`), { codes: response.error.codes });
    return response.output;
  }
  async function issue(holder) {
    const response = await fetch(origin + '/credential', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ holder }) });
    const reply = await response.text();
    assert(response.ok, `Local issuer refused credential: ${reply}`);
    return JSON.parse(reply).raw;
  }
  const ports = { repository: 'repository', keys: 'key_store', http: 'http', roots: 'roots_of_trust' };
  const optional = { type_metadata: 'type_metadata', key_attester: 'key_attester', wallet_attester: 'wallet_attester', log: 'log' };
  for (const name of [...Object.values(ports), ...Object.values(optional)]) assert(!(await transport.register(name)).error, `Register ${name}`);
  const refused = await transport.call(0, 'open', { repository_version: REPOSITORY_WIRE_VERSION, ports: { ...ports, issuer_keys: 'roots_of_trust' } });
  assert(refused.error?.codes.includes('config'), 'issuer_keys was accepted');
  const [optionalWallet] = await call(0, 'open', { repository_version: REPOSITORY_WIRE_VERSION, ports: { ...ports, ...optional } });
  await call(optionalWallet, 'release');
  const [wallet] = await call(0, 'open', { repository_version: REPOSITORY_WIRE_VERSION, ports });
  const expired = await transport.call(wallet, 'credentials.list', {}, 1);
  assert(expired.error?.codes.includes('deadline_exceeded'), 'Expired deadline accepted');
  const [bearer] = await call(wallet, 'credentials.receive', { format: 'dc+sd-jwt', raw: await issue(null), expectation: { dataset: 'bearer-sample' } });
  const generated = await host.invoke('key_store/key_store.generate', { input: { algorithm: 'ES256', count: 1, use: 'credential_binding' } });
  assert(!generated.error && generated.output.length === 1, `Holder key generation failed: ${generated.error?.message}`);
  const holder = generated.output[0];
  const [bound] = await call(wallet, 'credentials.import', { format: 'dc+sd-jwt', raw: await issue(holder.public), bound_keys: [holder] });
  const [listed] = await call(wallet, 'credentials.list');
  assert(listed.length === 2 && listed.every(c => c.parsed.claims.name === 'Ada') && listed.find(c => c.id === bound.id).record.bound_key === holder.id, 'Import/receive/list lost the credential or binding');

  const order = [];
  const queued = await Promise.all([1, 2].map(n => call(wallet, 'credentials.list').then(out => { order.push(n); return out; })));
  assert(queued.every(out => out[0].length === 2) && order.join() === '1,2' && transport.stats.maxEntries === 1, 'Host queue overlapped exports or changed order');
  const overlapping = await Promise.allSettled([transport.direct(wallet, 'credentials.list', {}), transport.direct(wallet, 'credentials.list', {})]);
  assert(overlapping[0].status === 'fulfilled' && !overlapping[0].value.error, 'First direct call failed');
  assert(overlapping[1].status === 'rejected' && overlapping[1].reason.message.includes('overlapping export'), 'Transport guard did not refuse overlap');
  assert((await call(wallet, 'credentials.list'))[0].length === 2, 'Instance unusable after transport refusal');
  let guestBusy = 0;
  host.onList = async reenter => {
    const refusal = await reenter(wallet, 'release', {});
    assert(refusal.error?.codes.includes('busy'), 'Guest did not refuse in-flight release');
    guestBusy++;
  };
  await call(wallet, 'credentials.list');
  assert(guestBusy === 1, 'Guest busy callback not reached');
  const controller = new AbortController();
  host.onList = async () => { queueMicrotask(() => controller.abort()); };
  const cancelled = await transport.call(wallet, 'credentials.list', {}, Date.now() + 30000, controller.signal);
  assert(cancelled.error?.codes.includes('call_cancelled'), 'Slow List did not observe host abort');
  host.onList = null;
  assert((await call(wallet, 'credentials.list'))[0].length === 2, 'Instance unusable after host abort');

  const invocation = await (await fetch(origin + '/request')).json();
  const [exchange] = await call(wallet, 'oid4vp.receive_dcapi_request', { invocation: { ...invocation, origin } });
  const [session] = await call(exchange, 'exchange.session');
  await call(session, 'session.select', { selections: [
    { query_id: 'bearer', credential_id: bearer.id, disclose: [['name']] },
    { query_id: 'identity', credential_id: bound.id, disclose: [['name']] },
  ], choices: [] });
  const [view] = await call(session, 'session.view');
  assert(view.items.length === 2 && view.items.every(item => item.disclosed.some(path => path.join('.') === 'name')), 'Consent view lacks names');
  await call(session, 'session.approve', { version: view.version });
  const [delivery] = await call(exchange, 'exchange.send');
  assert(delivery.dcapi?.data.response, 'Encrypted DC API response missing');
  const corrupt = structuredClone(delivery), parts = corrupt.dcapi.data.response.split('.');
  parts[3] = (parts[3][0] === 'A' ? 'B' : 'A') + parts[3].slice(1);
  corrupt.dcapi.data.response = parts.join('.');
  const invalid = await fetch(origin + '/verify', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(corrupt) });
  assert(invalid.status === 400, 'Local verifier accepted corrupt ciphertext');
  const response = await fetch(origin + '/verify', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(delivery) });
  const reply = await response.text();
  assert(response.ok, `Local verifier refused bearer or holder proof: ${reply}`);
  const verified = JSON.parse(reply);
  assert(verified.names.join() === 'Ada,Ada' && verified.keyBound, 'Local verifier result changed');
  for (const stored of [bearer, bound]) {
    const [updated] = await call(wallet, 'credentials.get', { id: stored.id });
    assert(Date.parse(updated.record.last_presentation_prepared_at) > 0 && updated.record.version > updated.record.added_version, 'Presentation use was not stored');
  }
  await call(session, 'release');
  await call(exchange, 'release');
  for (const method of ['repository.add', 'repository.list', 'repository.get', 'repository.put', 'http.round_trip', 'key_store.generate', 'key_store.sign']) assert(host.calls[method] > 0, `Host port not called: ${method}`);
  const httpImports = host.calls['http.round_trip'] - httpBaseline;
  assert(httpImports === 2, `Wallet HTTP imports ${httpImports}, want 2`);
  await call(wallet, 'release');
  return { status: 'passed', rows: ['HTTP body above 128 KB', 'bearer receive', 'bound import', 'list', 'encrypted DC API response and KB-JWT verified locally', 'host queue', 'transport guard and recovery', 'guest refusal busy', 'host abort and recovery', 'deadline', 'optional registrations', 'issuer_keys refused'], calls: host.calls, httpImports, maxEntries: transport.stats.maxEntries, guestBusy };
}

// The candidate sample keeps its creation request, admission and Flow driver
// in memory. The bytes returned by pause are the portable saved checkpoint.
export async function checkpointScenario(driver, offerURL, observedMS, lifetimeMS) {
  const creation = await driver.prepare(observedMS, lifetimeMS);
  try {
    await driver.allocate(creation);
  } catch (error) {
    if (!error.codes?.includes('unavailable')) throw error;
    await driver.allocate();
  }
  await driver.receive(offerURL);
  let checkpoint;
  try {
    await driver.requestToken();
  } finally {
    checkpoint = await driver.pause();
  }
  return { creation, checkpoint };
}
