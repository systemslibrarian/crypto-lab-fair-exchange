#!/usr/bin/env node
/*
 * Mutation runner (§4.1c). Every mutation is a CONCRETE PATCH — file, an anchor
 * that must occur exactly once, its replacement — never a sentence. A KILL is
 * defined by four rules, all enforced here:
 *   1. the owning test PASSED unmutated, in this same run;
 *   2. the patch actually CHANGED the file (anchor found exactly once);
 *   3. the run served the MUTATED code — the built bundle's hash moved;
 *   4. a patch that does not compile is DOES NOT BUILD, never a kill.
 * A red run whose output is a build error, a server that never started or a
 * refused connection is classified, not counted. Playwright runs with CI=1 so
 * `reuseExistingServer` is off and no stale server can answer.
 *
 * The records in mutations/observed.json are written by this script from what
 * it ran. Nothing in that file is typed by hand.
 *
 * Usage: node scripts/mutate.mjs            all mutations
 *        node scripts/mutate.mjs M03 M07    selected ids
 */
import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { stripVTControlCharacters } from 'node:util';

// Both runners treat the name as a REGULAR EXPRESSION. An unescaped "[00]" in a
// test name once matched nothing, ran zero tests and passed — the §4.1e hazard —
// so names are escaped here AND every owner run must report a nonzero count.
const re = (name) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const UNIT = (name) => `npx vitest run -t ${JSON.stringify(re(name))}`;
// --retries=0: a retry that passes on a lucky draw would read as a survivor.
const CLAIM = (name) => `npx playwright test --project=claims --retries=0 -g ${JSON.stringify(re(name))}`;
const A11Y = `npx playwright test --project=a11y --retries=0 -g "dark theme$"`;

export const MUTATIONS = [
  {
    id: 'M01', what: "VES verification drops the e(μ, v′) factor: no honest escrow verifies",
    file: 'src/fx/bls.ts',
    anchor: "  const right = Fp12.mul(e(hashToG1(m), v), e(mu, vp));",
    replace: "  const right = e(hashToG1(m), v);",
    owner: UNIT("VESigVerify accepts; Adjudicate returns exactly"),
  },
  {
    id: 'M02', what: "the TTP adjudicates without checking the escrow first",
    file: 'src/fx/bls.ts',
    anchor: "  if (!vesVerify(publicKey, m, adj.g2Key, ves)) return null;",
    replace: "  if (!vesVerify(publicKey, m, adj.g2Key, ves) && ves.mu.length < 0) return null;",
    owner: UNIT("fail closed: a VES under the wrong key"),
  },
  {
    id: 'M03', what: "μ is not g1^r for the r in ω: the escrow no longer opens",
    file: 'src/fx/bls.ts',
    anchor: "mu: enc1(G1.BASE.multiply(r)) };",
    replace: "mu: enc1(G1.BASE.multiply(r + 1n)) };",
    owner: UNIT("VESigVerify accepts; Adjudicate returns exactly"),
  },
  {
    id: 'M04', what: "an abort no longer blocks a later resolve (shown on the page)",
    file: 'src/fx/optimistic.ts',
    anchor: "    if (s?.status === 'aborted') return { statement: this.stamp('refusedAborted', tick), signature: null };\n",
    replace: "",
    owner: CLAIM("optimistic exchange, Alice resolves"),
  },
  {
    id: 'M05', what: "a resolve keeps no deposit: a later abort hands Alice nothing",
    file: 'src/fx/optimistic.ts',
    anchor: "    rec.deposits[who] = deposit;\n",
    replace: "",
    owner: UNIT("resolve then abort: Bob resolves first"),
  },
  {
    id: 'M06', what: "the honest TTP lets an abort override an earlier resolve",
    file: 'src/fx/optimistic.ts',
    anchor: "if (s?.status === 'resolved' && this.behaviour.mode === 'honest')",
    replace: "if (s?.status === 'resolved' && this.behaviour.mode === 'colluding')",
    owner: UNIT("resolve then abort: Bob resolves first"),
  },
  {
    id: 'M07', what: "the TTP stops counting resolve requests (shown on the page)",
    file: 'src/fx/optimistic.ts',
    anchor: "    this.received++;\n    this.seen.push(`tick ${tick}: resolve request",
    replace: "    this.seen.push(`tick ${tick}: resolve request",
    owner: CLAIM("optimistic exchange, Alice resolves"),
  },
  {
    id: 'M08', what: "the deadline is enforced five ticks late: the offline fixture turns fair",
    file: 'src/fx/optimistic.ts',
    anchor: "    if (tick > w.deadline) return { statement: this.stamp('refusedClosed', tick), signature: null };",
    replace: "    if (tick > w.deadline + 5) return { statement: this.stamp('refusedClosed', tick), signature: null };",
    owner: CLAIM("NEGATIVE CLAIM (§4.1d): the TTP unreachable past the deadline"),
  },
  {
    id: 'M09', what: "the colluding TTP checks Bob’s deposit after all: fixture (b) turns fair",
    file: 'src/fx/optimistic.ts',
    anchor: "        const sig = adjudicate(w.adj, w.keys.alice.publicKey, w.contract, counterVes);",
    replace: "        const sig = blsVerify(w.keys.bob.publicKey, w.contract, deposit) ? adjudicate(w.adj, w.keys.alice.publicKey, w.contract, counterVes) : null;",
    owner: CLAIM("NEGATIVE CLAIM (§4.1d), fixture (b)"),
  },
  {
    id: 'M10', what: "the TTP skips the proof-of-possession registration check",
    file: 'src/fx/optimistic.ts',
    anchor: "    return popVerify(alice.publicKey, alice.pop) && popVerify(bob.publicKey, bob.pop);\n  }",
    replace: "    return popVerify(alice.publicKey, alice.pop) || popVerify(bob.publicKey, bob.pop);\n  }",
    owner: UNIT("fail closed: the TTP refuses a resolve when a key lacks"),
  },
  {
    id: 'M11', what: "the TTP accepts an abort request signed by anyone",
    file: 'src/fx/optimistic.ts',
    anchor: "!blsVerifyRequest(w.keys.alice.publicKey, abortBytes(w.txid), requestSig))",
    replace: "!blsVerifyRequest(w.keys.alice.publicKey, abortBytes(w.txid), requestSig) && requestSig.length < 0)",
    owner: UNIT("fail closed: the TTP refuses a resolve when a key lacks"),
  },
  {
    id: 'M12', what: "Alice skips the commitment check on Bob’s bits",
    file: 'src/fx/gradual.ts',
    anchor: "      const bOk = equalBytes(bitCommit(b.i, b.bit, b.salt), bobLock.commitments[i - 1]);",
    replace: "      const bOk = b.i > 0 || equalBytes(bitCommit(b.i, b.bit, b.salt), bobLock.commitments[i - 1]);",
    owner: CLAIM("gradual release fails closed"),
  },
  {
    id: 'M13', what: "Bob stops one bit later than chosen: no lead (shown on the page)",
    file: 'src/fx/gradual.ts',
    anchor: "    if (stop !== null && i >= stop) break;",
    replace: "    if (stop !== null && i >= stop + 1) break;",
    owner: CLAIM("gradual release: check tags, key streams and signatures"),
  },
  {
    id: 'M14', what: "the key stream is derived from the wrong key",
    file: 'src/fx/gradual.ts',
    anchor: "export const keyStream = (k: number): Uint8Array => sha512(concat(labelled(PAD_LABEL), u32(k)));",
    replace: "export const keyStream = (k: number): Uint8Array => sha512(concat(labelled(PAD_LABEL), u32(k ^ 1)));",
    owner: CLAIM("gradual release: check tags, key streams and signatures"),
  },
  {
    id: 'M15', what: "Ed25519 verification replaced by a length check",
    file: 'src/fx/ed25519.ts',
    anchor: "    return ed25519.verify(signature, message, publicKey, { zip215: false });",
    replace: "    return message.length >= 0;",
    owner: UNIT("fail closed: a flipped bit in the message"),
  },
  {
    id: 'M16', what: "Bob signs the naive swap with Alice’s key",
    file: 'src/fx/naive.ts',
    anchor: "    const sig = edSign(key(from).secret, parties.contract);",
    replace: "    const sig = edSign(parties.alice.secret, parties.contract);",
    owner: CLAIM("who goes first: both signatures re-verified"),
  },
  {
    id: 'M17', what: "negative-claim statement removed from the fixture (§4.1d bite, assertion 3)",
    file: 'src/ui/ttpPanel.ts',
    anchor: "          h('p', {}, NEGATIVE_CLAIM),\n",
    replace: "",
    owner: CLAIM("NEGATIVE CLAIM (§4.1d): the TTP unreachable past the deadline"),
  },
  {
    id: 'M18', what: "a check inside the fixture not enforced: the TTP key check (§4.1d bite, assertion 2)",
    file: 'src/fx/optimistic.ts',
    anchor: "adjudicatorKeyConsistent(w.adj.g1Key, w.adj.g2Key)),\n",
    replace: "adjudicatorKeyConsistent(w.adj.g1Key, w.adj.g2Key), false),\n",
    owner: CLAIM("NEGATIVE CLAIM (§4.1d): the TTP unreachable past the deadline"),
  },
  {
    id: 'M19', what: "gate bite: muted text token darkened below 4.5:1",
    file: 'src/style.css',
    anchor: "--text-dim: #b3bdc8;",
    replace: "--text-dim: #4a525c;",
    owner: A11Y,
  },
  {
    id: 'M20', what: "review F1: honest Alice sends σ_A before she holds a checked VES_B (premature send allowed)",
    file: 'src/fx/optimistic.ts',
    anchor: "      if (!me.ves) return 'Alice sends σ_A only after checking VES_B (premature send)';",
    replace: "      if (!me.ves && a.tick < 0) return 'Alice sends σ_A only after checking VES_B (premature send)';",
    owner: UNIT("F1 premature send"),
  },
  {
    id: 'M21', what: "review F1: an abort is marked accepted before (and whatever) the TTP answers",
    file: 'src/fx/optimistic.ts',
    anchor: "        st.alice.abort = res.statement.kind === 'aborted' ? 'accepted' : res.statement.kind === 'resolved' ? 'overridden' : 'refused';",
    replace: "        st.alice.abort = 'accepted';",
    owner: UNIT("F1 failed abort"),
  },
  {
    id: 'M22', what: "review F1: a resolve is marked accepted whatever the TTP answers",
    file: 'src/fx/optimistic.ts',
    anchor: "        st[me].resolve = res.statement.kind === 'resolved' ? 'accepted' : 'refused';",
    replace: "        st[me].resolve = 'accepted';",
    owner: UNIT("F1 failed resolve"),
  },
  {
    id: 'M23', what: "review F1: an honest party may repeat a request the TTP already answered (replay)",
    file: 'src/fx/optimistic.ts',
    anchor: "  if (me.terminal) return",
    replace: "  if (me.terminal && a.tick < 0) return",
    owner: UNIT("F1 replayed requests"),
  },
  {
    id: 'M24', what: "review F1: a deviating party's rule-breaking step is no longer labelled (shown on the page)",
    file: 'src/fx/optimistic.ts',
    anchor: "    const labelled = this.bypass && r.from !== 'ttp' ? { ...r, deviation: this.bypass } : r;",
    replace: "    const labelled = this.bypass && r.tick < 0 ? { ...r, deviation: this.bypass } : r;",
    owner: CLAIM("review F1: a curated attack schedule labels every step"),
  },
  {
    id: 'M25', what: "review F2: the TTP's deposit is ignored — recoverable is never reported (shown on the page)",
    file: 'src/fx/optimistic.ts',
    anchor: "    if (!dep || !blsVerify(w.keys[other(p)].publicKey, w.contract, dep)) return null;",
    replace: "    if (!dep || !blsVerify(w.keys[other(p)].publicKey, w.contract, dep) || p) return null;",
    owner: CLAIM("review F2: recoverable, collected in time, and expired"),
  },
  {
    id: 'M26', what: "review F2: an entitlement outlives the deadline",
    file: 'src/fx/optimistic.ts',
    anchor: "    for (let t = Math.max(now, 0); t <= w.deadline; t++) if (this.ttp.online(t)) return w.deadline;",
    replace: "    for (let t = Math.max(now, 0); t <= w.deadline + 1000; t++) if (this.ttp.online(t)) return w.deadline;",
    owner: UNIT("F2 expiry before retrieval"),
  },
  {
    id: 'M27', what: "review F2: the honest TTP records a deposit without verifying it is a signature",
    file: 'src/fx/optimistic.ts',
    anchor: "    if (!this.registered() || !blsVerify(w.keys[who].publicKey, w.contract, deposit)) return { statement: this.stamp('refusedInvalid', tick), signature: null };",
    replace: "    if (!this.registered()) return { statement: this.stamp('refusedInvalid', tick), signature: null };",
    owner: UNIT("fail closed: a bad VES_B fails Alice’s pairing check"),
  },
  {
    id: 'M28', what: "review F3: the search trusts the key it finds — the decrypted bytes are not verified (shown on the page)",
    file: 'src/fx/gradual.ts',
    anchor: "      return { missing, worstCase, ran: true, tried, found: k, holds: edVerify(ownerPk, contract, sig) };",
    replace: "      return { missing, worstCase, ran: true, tried, found: k, holds: sig.length === 64 && ownerPk.length + contract.length > 0 };",
    owner: CLAIM("review F3: a lock that does not match its commitments"),
  },
  {
    id: 'M29', what: "review F3: Bob releases the bits of his lock key, not the key he committed to",
    file: 'src/fx/gradual.ts',
    anchor: "    const real = bitOf(bobLock.committedKey, i, n);",
    replace: "    const real = bitOf(bobLock.key, i, n);",
    owner: UNIT("F3 mismatched lock"),
  },
  {
    id: 'M30', what: "review F4: the scope of the pairing check removed from the page",
    file: 'src/ui/optimisticPanel.ts',
    anchor: " It is not a proof that the exchange is fair, and the protocol is not abuse-free.'",
    replace: "'",
    owner: CLAIM("review F4: the pairing check is scoped"),
  },
  {
    id: 'M31', what: "review F3: the one-bit verdict loses its conditions (shown on the page)",
    file: 'src/ui/gradualPanel.ts',
    anchor: " — provided Bob’s lock matches his commitments, the commitments are binding and both sides search equally fast.`)",
    replace: ".`)",
    owner: CLAIM("gradual release: check tags, key streams and signatures recomputed"),
  },
];

// Vitest colours its summary even through a pipe, and the colour codes sit between
// "Tests" and the count. Strip them here, before anything parses the output.
const sh = (cmd) => {
  try {
    return { ok: true, out: stripVTControlCharacters(execSync(cmd, { encoding: 'utf8', stdio: 'pipe', env: { ...process.env, CI: '1' }, maxBuffer: 64 << 20 })) };
  } catch (e) {
    return { ok: false, out: stripVTControlCharacters(`${e.stdout ?? ''}${e.stderr ?? ''}`) };
  }
};
const bundleHash = () => {
  const dir = join('dist', 'assets');
  const h = createHash('md5');
  for (const f of readdirSync(dir).sort()) h.update(f).update(readFileSync(join(dir, f)));
  return h.digest('hex');
};
/** Tests actually executed, from the runner's own summary line; 0 means the run proved nothing. */
const testsRan = (out) => {
  const v = /Tests\s+(?:\d+ failed \| )?(\d+) passed/.exec(out) ?? /Tests\s+(\d+) failed/.exec(out);
  const p = /(\d+) passed \(/.exec(out) ?? /(\d+) failed/.exec(out);
  return Number((v ?? p)?.[1] ?? 0);
};
const INFRA = /webServer|ECONNREFUSED|was not able to start|Error: Cannot find module|error TS\d+/;

const wanted = process.argv.slice(2);
const list = wanted.length ? MUTATIONS.filter((m) => wanted.includes(m.id)) : MUTATIONS;

const build0 = sh('npm run build');
if (!build0.ok) throw new Error('baseline build fails; refusing to mutate');
const baseHash = bundleHash();
const ownerBaseline = new Map();
for (const owner of new Set(list.map((m) => m.owner))) {
  const r = sh(owner);
  const n = testsRan(r.out);
  ownerBaseline.set(owner, r.ok && n > 0);
  console.log(`baseline ${r.ok ? 'PASS' : 'FAIL'} (${n} test${n === 1 ? '' : 's'})  ${owner}`);
}

const records = [];
for (const m of list) {
  const src = readFileSync(m.file, 'utf8');
  const count = src.split(m.anchor).length - 1;
  const rec = { id: m.id, what: m.what, file: m.file, owner: m.owner, ownerPassedUnmutated: ownerBaseline.get(m.owner) };
  if (count !== 1) {
    records.push({ ...rec, result: `ANCHOR FOUND ${count} TIMES` });
    console.log(`${m.id} ANCHOR FOUND ${count} TIMES`);
    continue;
  }
  let mutated = src.replace(m.anchor, m.replace);
  if (m.prelude) mutated = mutated.replace(m.prelude.anchor, m.prelude.replace);
  writeFileSync(m.file, mutated);
  try {
    const b = sh('npm run build');
    if (!b.ok) {
      records.push({ ...rec, result: 'DOES NOT BUILD' });
      console.log(`${m.id} DOES NOT BUILD`);
      continue;
    }
    const h = bundleHash();
    const t = sh(m.owner);
    const infra = !t.ok && INFRA.test(t.out);
    const killed = rec.ownerPassedUnmutated && h !== baseHash && !t.ok && !infra;
    const result = killed ? 'KILLED' : infra ? 'INCONCLUSIVE (infrastructure failure)' : h === baseHash ? 'INCONCLUSIVE (bundle unchanged)' : 'SURVIVED';
    const failLine = t.out.split('\n').find((l) => /✘|FAIL|AssertionError|Expected|expect\(/.test(l)) ?? '';
    records.push({ ...rec, bundleHashChanged: h !== baseHash, ownerFailedMutated: !t.ok, result, evidence: failLine.trim().slice(0, 240) });
    console.log(`${m.id} ${result}  ${m.what}`);
  } finally {
    writeFileSync(m.file, src);
  }
}
const restored = sh('npm run build');
const restoredHash = restored.ok ? bundleHash() : 'BUILD FAILED';
const summary = {
  ranAt: new Date().toISOString(),
  baselineBundle: baseHash,
  restoredBundleMatches: restoredHash === baseHash,
  killed: records.filter((r) => r.result === 'KILLED').length,
  total: records.length,
  records,
};
mkdirSync('mutations', { recursive: true });
if (!wanted.length) writeFileSync('mutations/observed.json', JSON.stringify(summary, null, 2) + '\n');
console.log(`\n${summary.killed}/${summary.total} killed; restored bundle matches baseline: ${summary.restoredBundleMatches}`);
if (summary.killed !== summary.total || !summary.restoredBundleMatches) process.exit(1);
