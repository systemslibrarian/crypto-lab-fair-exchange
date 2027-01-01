import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { seededBytes } from '../testing/seeded';
import { edParties, runNaive, edContract, ED_CONTRACT_LABEL } from './naive';
import { bitCommit, checkTag, keyStream, runGradual, search, lock, GR_BITS, SEARCH_CAP, BIT_LABEL, TAG_LABEL, PAD_LABEL } from './gradual';
import { abortBytes, blsContract, COLLUDING, DEADLINE, Exchange, makeWorld, OFFLINE, outsiderChecks, ProtocolRuleError, runCheat, runExchange, runSchedule, SCHEDULE_DEVIATING, SCHEDULES, Ttp, statementBytes, BLS_CONTRACT_LABEL, type Action, type ScheduleKey } from './optimistic';
import { blsSign, blsSignRequest, blsVerify, vesCreate } from './bls';
import { hexOf } from './bytes';
import { edSign } from './ed25519';

const sha = (alg: string, ...parts: (Buffer | Uint8Array)[]) => new Uint8Array(createHash(alg).update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest());
const u32 = (n: number) => Buffer.from([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const lab = (s: string) => Buffer.concat([Buffer.from(s, 'ascii'), Buffer.from([0])]);

describe('exhibit 01 — the naive swap', () => {
  it('the contract encoding is label, 0x00, txid, both keys, text — byte for byte', () => {
    const txid = new Uint8Array(16).fill(9), a = new Uint8Array(32).fill(1), b = new Uint8Array(32).fill(2);
    expect(Buffer.from(edContract(txid, a, b, 'x')).equals(Buffer.concat([lab(ED_CONTRACT_LABEL), txid, a, b, Buffer.from('x')]))).toBe(true);
    expect(() => edContract(new Uint8Array(15), a, b)).toThrow('16 bytes');
  });

  it('whoever sends second and walks away ends holding a valid signature while the first holds nothing; sending back is fair', () => {
    const p = edParties(seededBytes(1));
    const cheat = runNaive('alice', false, p);
    expect([cheat.bobHasAlices, cheat.aliceHasBobs, cheat.fair]).toEqual([true, false, false]);
    const cheat2 = runNaive('bob', false, p);
    expect([cheat2.aliceHasBobs, cheat2.bobHasAlices, cheat2.fair]).toEqual([true, false, false]);
    const honest = runNaive('alice', true, p);
    expect([honest.bobHasAlices, honest.aliceHasBobs, honest.fair]).toEqual([true, true, true]);
    expect(honest.steps.every((s) => s.check?.ok !== false)).toBe(true);
  });
});

describe('exhibit 02 — gradual release', () => {
  it('the encodings: key stream is SHA-512, check tag SHA-256, bit commitments SHA-256 — recomputed with node:crypto', () => {
    const salt = new Uint8Array(16).fill(0xab);
    expect(hexOf(keyStream(0x00abcdef))).toBe(hexOf(sha('sha512', lab(PAD_LABEL), u32(0x00abcdef))));
    expect(hexOf(checkTag(77))).toBe(hexOf(sha('sha256', lab(TAG_LABEL), u32(77))));
    expect(hexOf(bitCommit(5, 1, salt))).toBe(hexOf(sha('sha256', lab(BIT_LABEL), Buffer.from([5, 1]), salt)));
  });

  it('stopping after k of Alice’s bits leaves Bob missing n − k and Alice n − k + 1: worst-case work 2^(n−k) against 2^(n−k+1), exactly twice (hand arithmetic)', () => {
    const n = 12;
    for (const k of [1, 4, 7, 12]) {
      const r = runGradual({ n, stopAfter: k, committed: true, bobLies: false, cap: 12 }, edParties(seededBytes(k)), seededBytes(100 + k));
      expect(r.bobReceived.length).toBe(k);
      expect(r.aliceReceived.length).toBe(k - 1);
      expect(r.bobSearch.missing).toBe(n - k);
      expect(r.aliceSearch.missing).toBe(n - k + 1);
      expect(r.aliceSearch.worstCase / r.bobSearch.worstCase).toBe(2);
      expect(r.lead).toBe(1);
      expect([r.bobSearch.holds, r.aliceSearch.holds]).toEqual([true, true]);
      expect(r.bobSearch.found).toBe(r.aliceLock.key);
      expect(r.bobSearch.tried).toBeLessThanOrEqual(r.bobSearch.worstCase);
    }
  });

  it('honest completion: both hold all n bits and the other’s signature; lead 0', () => {
    const r = runGradual({ stopAfter: null, committed: true, bobLies: false }, edParties(seededBytes(3)), seededBytes(4));
    expect([r.bobReceived.length, r.aliceReceived.length, r.lead, r.n]).toEqual([GR_BITS, GR_BITS, 0, GR_BITS]);
    expect([r.bobSearch.holds, r.aliceSearch.holds, r.bobSearch.tried, r.aliceSearch.tried]).toEqual([true, true, 1, 1]);
  });

  it('fail closed: with commitments on, Bob’s first wrong bit stops Alice; with them off she accepts junk and her search finds nothing', () => {
    const p = edParties(seededBytes(5));
    const caught = runGradual({ n: 16, stopAfter: null, committed: true, bobLies: true }, p, seededBytes(6));
    expect([caught.aliceStoppedOnBadBit, caught.bobReceived.length, caught.aliceReceived.length, caught.lead]).toEqual([true, 1, 0, 1]);
    expect(caught.checks.find((c) => c.key === 'alice-checks-1')?.ok).toBe(false);
    const fooled = runGradual({ n: 16, stopAfter: 16, committed: false, bobLies: true }, p, seededBytes(6));
    expect([fooled.bobReceived.length, fooled.aliceReceived.length, fooled.aliceTrueBits, fooled.lead]).toEqual([16, 15, 0, 16]);
    expect(fooled.bobSearch.holds).toBe(true);
    expect([fooled.aliceSearch.ran, fooled.aliceSearch.found, fooled.aliceSearch.holds, fooled.aliceSearch.tried]).toEqual([true, null, false, 2]);
  });

  it('a search longer than the cap is counted, not run', () => {
    const p = edParties(seededBytes(8));
    const l = lock(edSign(p.alice.secret, p.contract), GR_BITS, seededBytes(9));
    const s = search([], GR_BITS, l, p.alice.publicKey, p.contract);
    expect([s.ran, s.worstCase, s.missing]).toEqual([false, 2 ** GR_BITS, GR_BITS]);
    expect(SEARCH_CAP).toBe(16);
    expect(() => runGradual({ n: 8, stopAfter: 9, committed: true, bobLies: false }, p)).toThrow('stopAfter');
  });
});

describe('exhibits 03 and 04 — optimistic exchange with BGLS escrows', () => {
  const world = () => makeWorld(seededBytes(42));

  it('the contract encoding includes the three keys and the deadline, byte for byte', () => {
    const t = new Uint8Array(16), a = new Uint8Array(96).fill(1), b = new Uint8Array(96).fill(2), c = new Uint8Array(96).fill(3);
    expect(Buffer.from(blsContract(t, a, b, c, 10, 'y')).equals(Buffer.concat([lab(BLS_CONTRACT_LABEL), t, a, b, c, u32(10), Buffer.from('y')]))).toBe(true);
    expect(statementBytes(t, 'aborted', 7).length).toBe(lab('crypto-lab-fair-exchange/ttp/v1').length + 16 + 1 + 4);
  });

  it('honest path: four flows, both hold the other’s signature, the TTP receives 0 messages and sees nothing', { timeout: 60_000 }, /* measured 0.5 s on a laptop; CI runners are slower */ () => {
    const r = runSchedule('honest', { mode: 'honest' }, world());
    expect([r.aliceHasBobs, r.bobHasAlices, r.fair, r.ttpReceived, r.ttpSeen.length, r.transcript.length]).toEqual([true, true, true, 0, 0, 4]);
    expect(r.checks.every((c) => c.ok)).toBe(true);
  });

  it('Bob withholds σ_B: Alice’s A-resolve extracts σ_B from VES_B — byte-identical to the σ_B Bob would have sent (BLS is deterministic)', () => {
    const w = world();
    const r = runSchedule('bobWithholds', { mode: 'honest' }, w);
    expect([r.aliceHasBobs, r.bobHasAlices, r.fair, r.ttpReceived]).toEqual([true, true, true, 1]);
    expect(hexOf(r.aliceHolds!)).toBe(hexOf(blsSign(w.keys.bob.x, w.contract)));
  });

  it('Alice aborts before VES_B: neither holds a signature; a later B-resolve is refused (abort blocks resolve)', () => {
    const a = runSchedule('aliceAborts', { mode: 'honest' }, world());
    expect([a.aliceHasBobs, a.bobHasAlices, a.fair]).toEqual([false, false, true]);
    const r = runSchedule('abortThenResolve', { mode: 'honest' }, world());
    expect([r.aliceHasBobs, r.bobHasAlices, r.fair]).toEqual([false, false, true]);
    expect(r.transcript.at(-1)?.label).toBe('refusedAborted');
  });

  it('resolve then abort: Bob resolves first, so Alice’s abort hands her Bob’s deposited signature (resolve turns abort into a hand-over)', () => {
    const r = runSchedule('resolveThenAbort', { mode: 'honest' }, world());
    expect([r.aliceHasBobs, r.bobHasAlices, r.fair, r.ttpReceived]).toEqual([true, true, true, 2]);
    expect(r.transcript.at(-1)?.label).toBe('resolved');
  });

  it('fail closed: a bad VES_B fails Alice’s pairing check and she aborts; junk deposits and unsigned aborts are refused by the honest TTP', { timeout: 60_000 }, /* measured 0.6 s on a laptop; CI runners are slower */ () => {
    const r = runSchedule('badVes', { mode: 'honest' }, world());
    expect(r.checks.find((c) => c.key === 'alice-checks-ves')?.ok).toBe(false);
    expect([r.aliceHasBobs, r.bobHasAlices, r.fair]).toEqual([false, false, true]);
    const junk: Action[] = [{ tick: 1, who: 'alice', act: 'send-ves' }, { tick: 2, who: 'bob', act: 'resolve', deposit: 'junk' }];
    const j = runExchange(junk, { mode: 'honest' }, world(), ['bob']);
    expect([j.bobHasAlices, j.transcript.at(-1)?.label]).toEqual([false, 'refusedInvalid']);
    expect(() => runExchange([{ tick: 2, who: 'alice', act: 'send-sig' }, { tick: 1, who: 'bob', act: 'send-sig' }], { mode: 'honest' }, world(), ['alice', 'bob'])).toThrow('tick order');
  });

  it('fail closed: the TTP refuses a resolve when a key lacks a valid proof of possession, and an abort not signed by Alice', () => {
    const w = world();
    const forged = { ...w, keys: { ...w.keys, bob: { ...w.keys.bob, pop: w.keys.alice.pop } } };
    const r = runExchange([{ tick: 1, who: 'alice', act: 'send-ves' }, { tick: 2, who: 'bob', act: 'resolve' }], { mode: 'honest' }, forged, ['bob']);
    expect(r.checks.find((c) => c.key === 'pop')?.ok).toBe(false);
    expect([r.bobHasAlices, r.transcript.at(-1)?.label]).toEqual([false, 'refusedInvalid']);
    const ttp = new Ttp(w, { mode: 'honest' });
    expect(ttp.abort(3, blsSignRequest(w.keys.bob.x, abortBytes(w.txid))).statement.kind).toBe('refusedInvalid');
    expect(ttp.records.size).toBe(0);
    expect(ttp.abort(3, blsSignRequest(w.keys.alice.x, abortBytes(w.txid))).statement.kind).toBe('aborted');
    // After Alice's abort, Bob's resolve with a valid escrow is refused.
    const ves = vesCreate(w.keys.alice.x, w.contract, w.adj.g1Key, new Uint8Array(48).fill(3));
    expect(ttp.resolve(4, 'bob', ves, blsSign(w.keys.bob.x, w.contract)).statement.kind).toBe('refusedAborted');
  });

  it('the honest TTP refuses every request after the deadline', () => {
    const late: Action[] = [{ tick: 1, who: 'alice', act: 'send-ves' }, { tick: DEADLINE + 1, who: 'bob', act: 'resolve' }];
    const r = runExchange(late, { mode: 'honest' }, world(), ['bob']);
    expect([r.bobHasAlices, r.transcript.at(-1)?.label]).toEqual([false, 'refusedClosed']);
    const inTime: Action[] = [{ tick: 1, who: 'alice', act: 'send-ves' }, { tick: DEADLINE, who: 'bob', act: 'resolve' }];
    expect(runExchange(inTime, { mode: 'honest' }, world(), ['bob']).bobHasAlices).toBe(true);
  });

  it('NEGATIVE CLAIM (a): TTP offline until past the deadline — every check passes, Bob holds σ_A, Alice holds nothing', { timeout: 60_000 }, /* measured 0.7 s on a laptop; CI runners are slower */ () => {
    const w = world();
    const r = runSchedule('offlineFixture', OFFLINE, w);
    expect(r.checks.length).toBeGreaterThanOrEqual(6);
    expect(r.checks.every((c) => c.ok && c.enforced)).toBe(true);
    expect([r.bobHasAlices, r.aliceHasBobs, r.fair]).toEqual([true, false, false]);
    expect(blsVerify(w.keys.alice.publicKey, w.contract, r.bobHolds!)).toBe(true);
    expect(r.transcript.filter((t) => !t.delivered).length).toBe(1);
    // With a reachable TTP, honest Alice's first resolve succeeds (and she makes no second request).
    const reachable = runCheat('withhold', { mode: 'honest' }, world());
    expect([reachable.fair, reachable.transcript.filter((t) => t.to === 'ttp').length]).toEqual([true, 1]);
  });

  it('NEGATIVE CLAIM (b): a TTP colluding with Bob — every check passes, Bob holds σ_A, Alice holds a valid abort token and nothing else', { timeout: 60_000 }, /* measured 0.6 s on a laptop; CI runners are slower */ () => {
    const w = world();
    const r = runSchedule('collusionFixture', COLLUDING, w);
    expect(r.checks.every((c) => c.ok && c.enforced)).toBe(true);
    expect([r.bobHasAlices, r.aliceHasBobs, r.fair]).toEqual([true, false, false]);
    expect(runSchedule('collusionFixture', { mode: 'honest' }, world()).fair).toBe(true);
  });

  it('a colluding TTP that lies to Alice about an abort she never made is caught by her own record', () => {
    const r = runSchedule('bobWithholds', COLLUDING, world());
    expect(r.checks.find((c) => c.key.startsWith('alice-consistent'))?.ok).toBe(false);
  });

  it('exhibit 04 grid: each cheat against each TTP — unfair with every check green exactly for (withhold, offline) and (junk deposit, colluding)', { timeout: 60_000 }, /* measured 1.8 s on a laptop; CI runners are slower */ () => {
    const grid: [string, string, boolean, boolean][] = [];
    for (const cheat of ['withhold', 'junk-deposit'] as const) {
      for (const [name, b] of [['honest', { mode: 'honest' as const }], ['offline', OFFLINE], ['colluding', COLLUDING]] as const) {
        const r = runCheat(cheat, b, world());
        grid.push([cheat, name, r.fair, r.checks.every((c) => c.ok)]);
      }
    }
    expect(grid).toEqual([
      ['withhold', 'honest', true, true], ['withhold', 'offline', false, true], ['withhold', 'colluding', false, false],
      ['junk-deposit', 'honest', true, true], ['junk-deposit', 'offline', true, true], ['junk-deposit', 'colluding', false, true],
    ]);
  });

  it('not abuse-free: an outsider verifies VES_A and learns Alice is committed', () => {
    const w = world();
    const r = runSchedule('aliceAborts', { mode: 'honest' }, w);
    expect(outsiderChecks(w, r.escrows.alice!)).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------
// Outside review of 2027-01-01 (docs/review-2027-01-01.md). Expected values come from the rules
// as stated there (ASW §2.3's sub-protocol preconditions and this page's deadline), by hand.
// ---------------------------------------------------------------------------------------------
describe('review F1 — requested, accepted and terminal states; honest-party rules', () => {
  const world = () => makeWorld(seededBytes(77));
  const snapshotOf = (x: Exchange) => JSON.stringify({ st: x.st, n: x.transcript.length, ttp: x.ttp.received });

  it('F1 premature send: honest Alice refuses to send σ_A before she holds a checked VES_B — nothing is sent, nothing changes', () => {
    const x = new Exchange(world());
    x.apply({ tick: 1, who: 'alice', act: 'send-ves' });
    const before = snapshotOf(x);
    expect(() => x.apply({ tick: 2, who: 'alice', act: 'send-sig' })).toThrow(ProtocolRuleError);
    expect(() => x.apply({ tick: 2, who: 'alice', act: 'send-sig' })).toThrow('premature send');
    expect(snapshotOf(x)).toBe(before);
    expect([x.st.alice.sentSig, x.st.bob.holds]).toEqual([false, null]);
    // A VES_B that fails its pairing check is never "held": the send stays refused.
    const y = new Exchange(world(), { mode: 'honest' }, { deviating: ['bob'] });
    y.apply({ tick: 1, who: 'alice', act: 'send-ves' });
    y.apply({ tick: 2, who: 'bob', act: 'send-bad-ves' });
    expect(y.st.alice.ves).toBeNull();
    expect(() => y.apply({ tick: 3, who: 'alice', act: 'send-sig' })).toThrow('premature send');
    // Honest Bob sends σ_B only after verifying σ_A.
    const z = new Exchange(world());
    z.apply({ tick: 1, who: 'alice', act: 'send-ves' });
    z.apply({ tick: 2, who: 'bob', act: 'send-ves' });
    expect(() => z.apply({ tick: 3, who: 'bob', act: 'send-sig' })).toThrow('only after verifying σ_A');
    // …and Alice does not send σ_A once the deadline has passed (she could no longer resolve).
    expect(() => z.apply({ tick: DEADLINE + 1, who: 'alice', act: 'send-sig' })).toThrow('past the deadline');
  });

  it('F1 post-abort send: after her abort is ACCEPTED, Alice will not send σ_A; her state says accepted and terminal', () => {
    const x = new Exchange(world());
    x.apply({ tick: 1, who: 'alice', act: 'send-ves' });
    x.apply({ tick: 2, who: 'bob', act: 'send-ves' });
    x.apply({ tick: 3, who: 'alice', act: 'abort' });
    expect([x.st.alice.abort, x.st.alice.terminal]).toEqual(['accepted', 'aborted']);
    expect(() => x.apply({ tick: 4, who: 'alice', act: 'send-sig' })).toThrow('post-abort send');
    expect(x.st.bob.holds).toBeNull();
  });

  it('F1 failed abort: an abort refused after the deadline is recorded as REFUSED, not as an abort; an undelivered one stays REQUESTED and may be retried', () => {
    const x = new Exchange(world());
    x.apply({ tick: 1, who: 'alice', act: 'send-ves' });
    x.apply({ tick: DEADLINE + 1, who: 'alice', act: 'abort' });
    expect([x.st.alice.abort, x.st.alice.terminal, x.ttp.records.size]).toEqual(['refused', 'refusedClosed', 0]);
    expect(x.transcript.at(-1)?.label).toBe('refusedClosed');
    const y = new Exchange(world(), { mode: 'honest', offline: { from: 2, until: 4 } });
    y.apply({ tick: 1, who: 'alice', act: 'send-ves' });
    y.apply({ tick: 3, who: 'alice', act: 'abort' });
    expect([y.st.alice.abort, y.st.alice.terminal, y.ttp.received]).toEqual(['requested', null, 0]);
    y.apply({ tick: 5, who: 'alice', act: 'abort' }); // a retry of an undelivered request is not a replay
    expect([y.st.alice.abort, y.st.alice.terminal]).toEqual(['accepted', 'aborted']);
  });

  it('F1 failed resolve: a resolve the TTP refuses leaves the party REFUSED and holding nothing', () => {
    const x = new Exchange(world());
    x.apply({ tick: 1, who: 'alice', act: 'send-ves' });
    x.apply({ tick: 2, who: 'bob', act: 'send-ves' });
    x.apply({ tick: 3, who: 'alice', act: 'abort' });
    x.apply({ tick: 4, who: 'bob', act: 'resolve' }); // honest Bob: he sent VES_B and got no σ_A
    expect([x.st.bob.resolve, x.st.bob.terminal, x.st.bob.holds]).toEqual(['refused', 'refusedAborted', null]);
    const y = new Exchange(world());
    y.apply({ tick: 1, who: 'alice', act: 'send-ves' });
    y.apply({ tick: 2, who: 'bob', act: 'send-ves' });
    y.apply({ tick: DEADLINE + 1, who: 'bob', act: 'resolve' });
    expect([y.st.bob.resolve, y.st.bob.terminal, y.st.bob.holds, y.ttp.records.size]).toEqual(['refused', 'refusedClosed', null, 0]);
  });

  it('F1 replayed requests: an honest party does not repeat a request after a final answer; a replay sent anyway changes nothing at the TTP', () => {
    const x = new Exchange(world());
    x.apply({ tick: 1, who: 'alice', act: 'send-ves' });
    x.apply({ tick: 2, who: 'alice', act: 'abort' });
    expect(() => x.apply({ tick: 3, who: 'alice', act: 'abort' })).toThrow('replay');
    // A deviating Bob replays his resolve: labelled, and the TTP's record is unchanged.
    const w = world();
    const y = new Exchange(w, { mode: 'honest' }, { deviating: ['bob'] });
    y.apply({ tick: 1, who: 'alice', act: 'send-ves' });
    y.apply({ tick: 2, who: 'bob', act: 'send-ves' });
    y.apply({ tick: 3, who: 'bob', act: 'resolve' });
    const rec = () => JSON.stringify([...y.ttp.records.entries()].map(([k, v]) => [k, v.status, Object.fromEntries(Object.entries(v.deposits).map(([p, d]) => [p, hexOf(d!)]))]));
    const before = rec();
    y.apply({ tick: 4, who: 'bob', act: 'resolve' });
    expect(rec()).toBe(before);
    expect(y.transcript.at(-2)?.deviation).toContain('replay');
    expect(y.transcript.at(-1)?.label).toBe('resolved');
    // Alice's signed abort request replayed by an outsider: the same answer, the same record; not valid for another transaction.
    const ttp = new Ttp(w, { mode: 'honest' });
    const req = blsSignRequest(w.keys.alice.x, abortBytes(w.txid));
    expect([ttp.abort(2, req).statement.kind, ttp.abort(3, req).statement.kind, ttp.records.size]).toEqual(['aborted', 'aborted', 1]);
    const other = makeWorld(seededBytes(78));
    expect(new Ttp({ ...other, keys: w.keys }, { mode: 'honest' }).abort(2, req).statement.kind).toBe('refusedInvalid');
  });

  it('F1 curated schedules: every step that breaks an honest-party rule is by the schedule’s deviating party and is labelled; run with nobody deviating, those schedules refuse', { timeout: 60_000 }, () => {
    const labelled: Record<string, string[]> = {};
    const behaviourOf = (k: ScheduleKey) => (k === 'offlineFixture' ? OFFLINE : k === 'collusionFixture' ? COLLUDING : { mode: 'honest' as const });
    for (const key of Object.keys(SCHEDULES) as ScheduleKey[]) {
      const r = runSchedule(key, behaviourOf(key), world());
      const dev = r.transcript.filter((t) => t.deviation);
      for (const t of dev) expect(SCHEDULE_DEVIATING[key]).toContain(t.from);
      labelled[key] = dev.map((t) => t.label);
      if (dev.length) expect(() => runExchange(SCHEDULES[key], behaviourOf(key), world())).toThrow(ProtocolRuleError);
      else expect(() => runExchange(SCHEDULES[key], behaviourOf(key), world())).not.toThrow();
    }
    // By hand from the rules: Bob resolving without having sent VES_B, a bad escrow, a junk deposit.
    expect(labelled).toEqual({
      honest: [], bobWithholds: [], aliceAborts: [], abortThenResolve: ['B-resolve'], resolveThenAbort: ['B-resolve'], badVes: ['VES_B'],
      bobResolves: [], bobResolvesAliceCollects: [], bobResolvesAliceLate: [], offlineFixture: [], collusionFixture: ['B-resolve'],
    });
  });
});

describe('review F2 — holdings versus an outstanding recovery entitlement', () => {
  const world = () => makeWorld(seededBytes(91));

  it('F2 three outcomes besides unfair: both hold, neither holds, and RECOVERABLE — Bob holds σ_A, Alice holds nothing yet, and the TTP holds Bob’s deposit for her until the deadline', { timeout: 60_000 }, () => {
    expect(runSchedule('honest', { mode: 'honest' }, world()).outcome).toBe('both-hold');
    expect(runSchedule('aliceAborts', { mode: 'honest' }, world()).outcome).toBe('neither-holds');
    const w = world();
    const r = runSchedule('bobResolves', { mode: 'honest' }, w);
    expect([r.bobHasAlices, r.aliceHasBobs, r.fair, r.outcome]).toEqual([true, false, false, 'recoverable']);
    expect(r.entitlement).toEqual({ who: 'alice', until: DEADLINE });
    expect(r.judgedAt).toBe(3);
  });

  it('F2 resolve followed by retrieval: Alice’s abort becomes a hand-over of Bob’s deposit — byte-identical to σ_B — and both hold', () => {
    const w = world();
    const r = runSchedule('bobResolvesAliceCollects', { mode: 'honest' }, w);
    expect([r.outcome, r.entitlement, r.transcript.at(-1)?.label]).toEqual(['both-hold', null, 'resolved']);
    expect(hexOf(r.aliceHolds!)).toBe(hexOf(blsSign(w.keys.bob.x, w.contract)));
  });

  it('F2 expiry before retrieval: the deadline governs collecting a deposit too — after it the TTP refuses, and RECOVERABLE becomes unfair', () => {
    const r = runSchedule('bobResolvesAliceLate', { mode: 'honest' }, world());
    expect([r.outcome, r.entitlement, r.transcript.at(-1)?.label]).toEqual(['unfair', null, 'refusedClosed']);
    // The same run judged before Alice returns: recoverable at the deadline, unfair one tick after it.
    const x = new Exchange(world());
    for (const a of SCHEDULES.bobResolves) x.apply(a);
    expect([x.result(DEADLINE).outcome, x.result(DEADLINE + 1).outcome]).toEqual(['recoverable', 'unfair']);
  });

  it('F2 an entitlement needs an honest TTP that holds a valid deposit and can still be reached before the deadline', () => {
    // A colluding TTP keeps no deposit: fixture (b) is unfair, not recoverable.
    expect(runSchedule('collusionFixture', COLLUDING, world()).outcome).toBe('unfair');
    // Unreachable from tick 4 through the deadline: recoverable judged at 3, unfair judged at 4.
    const x = new Exchange(world(), { mode: 'honest', offline: { from: 4, until: DEADLINE } });
    for (const a of SCHEDULES.bobResolves) x.apply(a);
    expect([x.result(3).outcome, x.result(4).outcome]).toEqual(['recoverable', 'unfair']);
  });
});

describe('review F3 — a lock that does not match its commitments', () => {
  it('F3 mismatched lock: every commitment check passes and Alice’s search finds the committed key, yet it does not open Bob’s signature — the one-bit bound needs a consistent lock', () => {
    const p = edParties(seededBytes(21));
    const r = runGradual({ n: 16, stopAfter: null, committed: true, bobLies: false, bobMismatched: true }, p, seededBytes(22));
    expect(r.checks.every((c) => c.ok)).toBe(true);
    expect(r.aliceReceived.length).toBe(16);
    expect(r.bobLock.key).not.toBe(r.bobLock.committedKey);
    // Alice received exactly the committed key's bits, in order.
    expect(r.aliceReceived).toEqual(Array.from({ length: 16 }, (_, j) => (r.bobLock.committedKey >>> (15 - j)) & 1));
    expect([r.aliceSearch.found, r.aliceSearch.tried, r.aliceSearch.holds]).toEqual([r.bobLock.committedKey, 1, false]);
    expect([r.bobSearch.holds, r.bobLockLinked]).toEqual([true, false]);
    // The decrypted bytes are not Bob's signature; the key that would open them was never released.
    const opened = Buffer.from(r.bobLock.ciphertext).map((b, i) => b ^ createHash('sha512').update(Buffer.concat([lab(PAD_LABEL), u32(r.bobLock.key)])).digest()[i]);
    expect(Buffer.from(opened).equals(Buffer.from(edSign(p.bob.secret, p.contract)))).toBe(true);
    // The same parties with an honest lock: linked, and Alice holds Bob's signature.
    const ok = runGradual({ n: 16, stopAfter: null, committed: true, bobLies: false }, p, seededBytes(22));
    expect([ok.bobLockLinked, ok.aliceSearch.holds, ok.bobLock.key === ok.bobLock.committedKey]).toEqual([true, true, true]);
  });
});
