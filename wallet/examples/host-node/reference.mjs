// The native reference Repository as a local process the Node host starts.
//
// The host forwards each repository.* request of its Wallet to the process
// as the exact bytes the Wallet sent, and hands the process's answer back
// unchanged: the reference alone checks the revision, deadlines and inputs,
// and keeps every uint64 and error code it writes.

import { spawn } from 'node:child_process';
import { parseJSON, stringifyJSON, uint64 } from './json.mjs';

// startReference starts the process. Its lifecycle has one end: when the
// process closes its output, or fails to start, every call and hold still
// waiting fails with that cause, after every complete answer line it wrote
// has been delivered.
export function startReference(binary) {
  const child = spawn(binary, [], { stdio: ['pipe', 'pipe', 'inherit'] });
  const pending = new Map(), received = [], holds = new Map();
  let next = 0, buffer = '', ended, end;
  const exited = new Promise(resolve => { end = resolve; });
  function finish(cause) {
    if (ended) return;
    ended = buffer ? `${cause} after a partial answer line` : cause;
    for (const { reject } of [...pending.values(), ...holds.values()]) reject(new Error(ended));
    pending.clear();
    holds.clear();
    end({ cause: ended });
  }
  child.on('error', error => finish(`reference process failed: ${error.message}`));
  child.on('close', (code, signal) => finish(`reference process exited with ${code ?? signal}`));
  // A write to a process that ended fails its call, not the host.
  child.stdin.on('error', () => {});
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', chunk => {
    buffer += chunk;
    let at;
    while ((at = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, at), space = line.indexOf(' ');
      buffer = buffer.slice(at + 1);
      if (line.startsWith('held ')) {
        const method = pending.get(line.slice(space + 1))?.method;
        holds.get(method)?.resolve();
        holds.delete(method);
        continue;
      }
      pending.get(line.slice(0, space))?.resolve(line.slice(space + 1));
      pending.delete(line.slice(0, space));
    }
  });
  const write = line => { if (!ended) child.stdin.write(line); };
  return {
    pid: child.pid,
    // received lists the methods the process was sent, in order.
    received,
    // exited resolves with the cause that ended the process.
    exited,
    // call sends request, the exact request text, and returns the exact
    // answer text. An abort of signal cancels the call's context in the
    // process; the answer is still the reference's.
    call(ref, method, request, signal) {
      if (request.includes('\n') || !/^[a-z_.]+$/.test(method)) throw new Error(`unframeable ${method} request`);
      if (ended) return Promise.reject(new Error(ended));
      const id = String(++next);
      const answer = new Promise((resolve, reject) => pending.set(id, { resolve, reject, method }));
      received.push(method);
      write(`${id} ${uint64(ref)} ${method} ${request}\n`);
      if (signal) {
        const cancel = () => { if (pending.has(id)) write(`cancel ${id}\n`); };
        if (signal.aborted) cancel();
        else signal.addEventListener('abort', cancel, { once: true });
        answer.finally(() => signal.removeEventListener('abort', cancel)).catch(() => {});
      }
      return answer;
    },
    // hold makes the process hold the next call of method until it is
    // cancelled or its deadline passes, and resolves once that call is held.
    // A method has one pending hold at most; a second is refused.
    hold(method) {
      if (ended) return Promise.reject(new Error(ended));
      if (holds.has(method)) return Promise.reject(new Error(`a hold of ${method} is already pending`));
      const held = new Promise((resolve, reject) => holds.set(method, { resolve, reject }));
      write(`hold ${method}\n`);
      return held;
    },
    // kill stops the process without a release, as a crash would.
    kill() { child.kill('SIGKILL'); return exited; },
    // close ends the process's input: its calls in flight are cancelled and answer.
    close() { child.stdin.end(); return exited; },
  };
}

// control sends one reference.* call and returns its output, or throws its refusal.
export async function control(process, ref, method, input) {
  const response = parseJSON(await process.call(ref, method, stringifyJSON({ input })));
  if (response.error) throw Object.assign(new Error(`${method}: ${response.error.message}`), { codes: response.error.codes });
  return response.output;
}

export const openReference = async (process, config) => uint64((await control(process, 0n, 'reference.open', config)).reference);

// repository sends one repository.* call at version, as a host reads its
// own reference, and returns its output or throws its refusal.
export async function repository(process, ref, version, method, input = {}) {
  const response = parseJSON(await process.call(ref, method, stringifyJSON({ input, repository_version: version })));
  if (response.error) throw Object.assign(new Error(`${method}: ${response.error.message}`), { codes: response.error.codes });
  return response.output;
}
