export function refuse(code, message = code) {
  throw Object.assign(new Error(message), { abiCode: code });
}
