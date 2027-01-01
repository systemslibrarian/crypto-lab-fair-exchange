import { createPublicKey, verify as nodeVerify } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import vectors from './rfc8032-vectors.json';
import { edKeyFromSeed, edSign, edVerify } from './ed25519';
import { fromHex, hexOf } from './bytes';

const nodeKey = (pub: Uint8Array) => createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(pub)]), format: 'der', type: 'spki' });

describe('Ed25519 known answers (RFC 8032 §7.1)', () => {
  it('the five RFC 8032 Ed25519 vectors, including the 1023-byte message: public key and signature match the RFC', () => {
    expect(vectors.vectors.map((v) => v.name)).toEqual(['TEST 1', 'TEST 2', 'TEST 3', 'TEST 1024', 'TEST SHA(abc)']);
    expect(vectors.vectors[3].message.length / 2).toBe(1023);
    for (const v of vectors.vectors) {
      const k = edKeyFromSeed(fromHex(v.secret));
      expect(hexOf(k.publicKey), v.name).toBe(v.public);
      const sig = edSign(k.secret, fromHex(v.message));
      expect(hexOf(sig), v.name).toBe(v.signature);
      expect(edVerify(k.publicKey, fromHex(v.message), sig)).toBe(true);
    }
  });

  it('fail closed: a flipped bit in the message, signature or key, and malformed lengths, are "not valid"', () => {
    const v = vectors.vectors[2];
    const pub = fromHex(v.public);
    const msg = fromHex(v.message);
    const sig = fromHex(v.signature);
    expect(edVerify(pub, msg, sig)).toBe(true);
    expect(edVerify(pub, Uint8Array.from(msg, (b, i) => (i === 0 ? b ^ 1 : b)), sig)).toBe(false);
    expect(edVerify(pub, msg, Uint8Array.from(sig, (b, i) => (i === 40 ? b ^ 1 : b)))).toBe(false);
    expect(edVerify(fromHex(vectors.vectors[1].public), msg, sig)).toBe(false);
    expect(edVerify(pub, msg, sig.subarray(0, 63))).toBe(false);
    expect(edVerify(pub, msg, new Uint8Array(64))).toBe(false);
    expect(() => edKeyFromSeed(new Uint8Array(31))).toThrow('32 bytes');
  });

  it('the lab’s own signatures verify under node:crypto (independent implementation)', () => {
    const k = edKeyFromSeed(Uint8Array.from({ length: 32 }, (_, i) => i * 7));
    const m = new TextEncoder().encode('a contract');
    expect(nodeVerify(null, Buffer.from(m), nodeKey(k.publicKey), Buffer.from(edSign(k.secret, m)))).toBe(true);
  });
});
