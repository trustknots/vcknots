export function encode(bytes) {
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 8192) binary += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
  return btoa(binary);
}
export const decode = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));
export const utf8 = text => new TextEncoder().encode(text);
export const base64url = bytes => encode(bytes).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
export const digest = async bytes => base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
