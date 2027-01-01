/**
 * Ed25519 (RFC 8032) for the naive swap and the gradual release.
 *
 * Real Ed25519, computed by @noble/curves (audited, dependency-free; chosen over WebCrypto
 * because WebCrypto's Ed25519 is asynchronous and not in every browser this lab supports).
 * Verification is strict RFC 8032 (zip215 off). src/fx/ed25519.test.ts pins the five
 * RFC 8032 §7.1 vectors, including the 1023-byte TEST 1024, and re-verifies the lab's
 * own signatures with node:crypto.
 */
import { ed25519 } from '@noble/curves/ed25519.js';

export const SIG_BYTES = 64;

export interface EdKey {
  readonly secret: Uint8Array;
  readonly publicKey: Uint8Array;
}

/** A key pair from a 32-byte seed (RFC 8032 "secret key"). */
export function edKeyFromSeed(seed: Uint8Array): EdKey {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new TypeError('An Ed25519 secret key is 32 bytes.');
  return { secret: seed, publicKey: ed25519.getPublicKey(seed) };
}

export function edSign(secret: Uint8Array, message: Uint8Array): Uint8Array {
  return ed25519.sign(message, secret);
}

/** Strict RFC 8032 verification; any malformed input is simply "not valid". */
export function edVerify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (!(signature instanceof Uint8Array) || signature.length !== SIG_BYTES || publicKey.length !== 32) return false;
  try {
    return ed25519.verify(signature, message, publicKey, { zip215: false });
  } catch {
    return false;
  }
}
