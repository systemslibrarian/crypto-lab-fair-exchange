/** Byte helpers shared by the exchange modules. */

export const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

export function hexOf(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

/** Strict hex: even length, hex digits only. Throws on anything else. */
export function fromHex(s: string): Uint8Array {
  if (typeof s !== 'string' || s.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(s)) throw new TypeError('Not a hex string.');
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

/** A 4-byte big-endian unsigned integer. */
export function u32(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new RangeError('u32 out of range');
  return Uint8Array.of(n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
}

export type RandomBytes = (n: number) => Uint8Array;
/** The page's only source of randomness. A unit test pins it. */
export const webRandom: RandomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

/** A label, then 0x00, as the start of every domain-separated encoding in this lab. */
export const labelled = (label: string): Uint8Array => concat(utf8(label), Uint8Array.of(0));
