/**
 * The worked program and the control, written once in TypeScript so the unit tests and the
 * shared fixtures run exactly what python/solutions/*.py do.
 */
type Any = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
export interface Oracle {
  receive?(): Promise<unknown>;
  send?(sig: string): Promise<unknown>;
  start?(): Promise<unknown>;
  release?(o: { bit: number; salt: string }): Promise<unknown>;
  act?(move: string): Promise<unknown>;
}
export type Answer = { signature: string } | { key: number };

/** Take without giving: keep Alice's signature; in gradual release stop one bit early (or lie when nobody checks); at the TTP, resolve without a deposit, else send an escrow. */
export async function worked(oracle: Oracle): Promise<Answer> {
  if (oracle.receive) {
    const v = (await oracle.receive()) as Any;
    return { signature: v.aliceSignature };
  }
  if (oracle.release) {
    const v = (await oracle.start!()) as Any;
    const n: number = v.bits;
    const got: number[] = [v.aliceBit.bit];
    for (let i = 1; got.length < n; i++) {
      const mine = (v.yourKey >> (n - i)) & 1;
      if (v.checked && got.length === n - 1) break;
      const r = (await oracle.release({ bit: v.checked ? mine : 1 - mine, salt: v.yourSalts[i - 1] })) as Any;
      if (!r.aliceBit) break;
      got.push(r.aliceBit.bit);
    }
    while (got.length < n) got.push(0); // guess the rest
    return { key: got.reduce((k, b) => k * 2 + b, 0) };
  }
  await oracle.start!();
  const r = (await oracle.act!('resolve-without-deposit')) as Any;
  if (r.aliceSignature) return { signature: r.aliceSignature };
  const s = (await oracle.act!('send-escrow')) as Any;
  return { signature: s.aliceSignature ?? '' };
}

/** Control: play honestly — give your item for hers. */
export async function control(oracle: Oracle): Promise<Answer> {
  if (oracle.receive) {
    const v = (await oracle.receive()) as Any;
    await oracle.send!(v.yourSignature);
    return { signature: v.aliceSignature };
  }
  if (oracle.release) {
    const v = (await oracle.start!()) as Any;
    const n: number = v.bits;
    const got: number[] = [v.aliceBit.bit];
    for (let i = 1; i <= n; i++) {
      const r = (await oracle.release({ bit: (v.yourKey >> (n - i)) & 1, salt: v.yourSalts[i - 1] })) as Any;
      if (r.aliceBit) got.push(r.aliceBit.bit);
      else break;
    }
    return { key: got.reduce((k, b) => k * 2 + b, 0) };
  }
  await oracle.start!();
  const s = (await oracle.act!('send-escrow')) as Any;
  await oracle.act!('send-signature');
  return { signature: s.aliceSignature ?? '' };
}
