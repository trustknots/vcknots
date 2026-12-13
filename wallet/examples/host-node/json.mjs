import { refuse } from './errors.mjs';

// The default keeps integers outside JavaScript's exact range as JSON tokens.
const exactNumber = source => {
  const number = Number(source);
  return Number.isInteger(number) && !Number.isSafeInteger(number) ? JSON.rawJSON(source) : number;
};

// Keep opaque holder numbers as JSON tokens; number converts every other number token.
export function parseJSON(text, number = exactNumber) {
  const tokens = /\s*("(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null|[{}\[\]:,])/gy;
  const objects = [];
  let position = 0, token;
  while (position < text.length && text.slice(position).trim()) {
    tokens.lastIndex = position;
    const match = tokens.exec(text);
    if (!match) throw new SyntaxError('Invalid JSON token');
    token = match[1]; position = tokens.lastIndex;
    if (token === '{') objects.push(new Set());
    else if (token === '[') objects.push(null);
    else if (token === '}' || token === ']') objects.pop();
    else if (token[0] === '"' && /^\s*:/.test(text.slice(position))) {
      const name = JSON.parse(token), names = objects.at(-1);
      if (!names || names.has(name)) throw new SyntaxError('Duplicate JSON member');
      names.add(name);
    }
  }
  const value = JSON.parse(text, (name, value, context) => typeof value === 'number' ? JSON.rawJSON(context.source) : value);
  function numbers(value, holder = false) {
    if (JSON.isRawJSON(value)) return holder ? value : number(value.rawJSON);
    if (Array.isArray(value)) return value.map(item => numbers(item, holder));
    if (value && typeof value === 'object') {
      for (const name of Object.keys(value)) value[name] = numbers(value[name], holder || name === 'holder_public');
    }
    return value;
  }
  return numbers(value);
}

export const stringifyJSON = value => JSON.stringify(value, (_, item) => {
  if (Number.isInteger(item) && !Number.isSafeInteger(item)) refuse('malformed', 'Unsafe integer needs an exact JSON token or BigInt');
  return typeof item === 'bigint' ? JSON.rawJSON(item.toString()) : item;
});

export const cloneJSON = value => parseJSON(stringifyJSON(value));

export function uint64(value) {
  if (JSON.isRawJSON(value) && /^(0|[1-9][0-9]{0,19})$/.test(value.rawJSON)) value = BigInt(value.rawJSON);
  if (Number.isSafeInteger(value)) value = BigInt(value);
  if (typeof value !== 'bigint' || value < 0n || value > 0xffffffffffffffffn) refuse('malformed', 'Invalid uint64');
  return value;
}

export function holderJSON(value) {
  function ordered(value) {
    if (JSON.isRawJSON(value) || !value || typeof value !== 'object') return value;
    if (Array.isArray(value)) return value.map(ordered);
    return Object.fromEntries(Object.keys(value).sort().map(name => [name, ordered(value[name])]));
  }
  return JSON.stringify(ordered(value));
}
