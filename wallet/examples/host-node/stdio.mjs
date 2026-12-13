import { parseJSON } from './json.mjs';
import { createHost } from './host.mjs';

const host = createHost('http://127.0.0.1', {});
let pendingPoll;
// Decode split UTF-8 code points before separating LF-delimited JSON frames.
process.stdin.setEncoding('utf8');
let pending = '';
process.stdin.on('data', chunk => {
  pending += chunk;
  let end;
  while ((end = pending.indexOf('\n')) !== -1) {
    const line = pending.slice(0, end);
    pending = pending.slice(end + 1);
    dispatch(line);
  }
});

async function dispatch(line) {
  try {
  const message = parseJSON(line);
  if ('cancelled' in message) { pendingPoll(message.cancelled); return; }
  const { method, request } = message;
  const controller = new AbortController();
  const deadline = request.deadline_ms ? AbortSignal.timeout(Math.max(0, request.deadline_ms - Date.now())) : controller.signal;
  const response = await host.invoke(`${method.split('.')[0]}/${method}`, request, undefined, {
    signal: AbortSignal.any([controller.signal, deadline]),
    async poll() {
      const cancelled = new Promise(resolve => { pendingPoll = resolve; });
      process.stdout.write('{"poll":true}\n');
      if (await cancelled) controller.abort();
    },
  });
  process.stdout.write(JSON.stringify(response) + '\n');
  } catch (error) {
    process.stdout.write(JSON.stringify({ error: { codes: ['malformed'], message: String(error) } }) + '\n');
  }
}
