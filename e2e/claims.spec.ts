import { createHash, createPublicKey, verify as edVerify } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { bls12_381 as bls } from '@noble/curves/bls12-381.js';
import { boot } from './gate';

/**
 * The claims suite (§4.1b): what the page SAYS, re-derived here by separate code.
 * Every exhibit publishes its evidence as JSON. This file re-verifies every Ed25519
 * signature with node:crypto, recomputes every SHA-256 check tag and SHA-512 key stream
 * with node:crypto, and re-checks every BLS signature and escrow with pairing equations
 * written here (the page's own BLS and VES code is not imported).
 */
const SIG_DST = 'CRYPTO-LAB-FAIR-EXCHANGE-V01-with-BLS12381G1_XMD:SHA-256_SSWU_RO_SIG_';
const hex = (s: string) => Buffer.from(s, 'hex');
const edKey = (pub: string) => createPublicKey({ key: Buffer.concat([hex('302a300506032b6570032100'), hex(pub)]), format: 'der', type: 'spki' });
const ed = (pub: string, msg: string, sig: string | null): boolean => sig !== null && edVerify(null, hex(msg), edKey(pub), hex(sig));
const u32 = (n: number) => Buffer.from([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const lab = (s: string) => Buffer.concat([Buffer.from(s, 'ascii'), Buffer.from([0])]);
const G1 = bls.G1.Point, G2 = bls.G2.Point, Fp12 = bls.fields.Fp12;
const hashToG1 = (m: string) => G1.fromAffine(bls.G1.hashToCurve(hex(m), { DST: SIG_DST }).toAffine());
/** e(σ, g2) = e(H(M), v), written here. */
const blsOk = (pub: string, msg: string, sig: string | null): boolean => {
  if (!sig) return false;
  try {
    return Fp12.eql(bls.pairing(G1.fromHex(sig), G2.BASE), bls.pairing(hashToG1(msg), G2.fromHex(pub)));
  } catch {
    return false;
  }
};
/** BGLS VESigVerify, written here: e(ω, g2) = e(H(M), v) · e(μ, v′). */
const vesOk = (pub: string, msg: string, ttp: string, v: { omega: string; mu: string }): boolean =>
  Fp12.eql(bls.pairing(G1.fromHex(v.omega), G2.BASE), Fp12.mul(bls.pairing(hashToG1(msg), G2.fromHex(pub)), bls.pairing(G1.fromHex(v.mu), G2.fromHex(ttp))));

async function raw<T>(page: Page, id: string): Promise<T> {
  return JSON.parse((await page.locator(`#${id} pre`).textContent()) ?? 'null') as T;
}
async function openTab(page: Page, name: RegExp): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
}
type Exchange = {
  contract: string; alicePublicKey: string; bobPublicKey: string; ttpG1Key: string; ttpG2Key: string; deadline: number;
  escrows: Record<string, { omega: string; mu: string }>; aliceHolds: string | null; bobHolds: string | null;
  aliceHasBobs: boolean; bobHasAlices: boolean; ttpReceived: number; ttpSeen: string[];
  transcript: { tick: number; from: string; to: string; label: string; delivered: boolean; deviation?: string | null; checks: { key: string; ok: boolean }[] }[];
};

test.describe('displayed claims', () => {
  test('who goes first: both signatures re-verified with node:crypto; the walk-away ends unfair, sending back ends fair', async ({ page }) => {
    await boot(page, 'dark');
    type Data = { contract: string; alicePublicKey: string; bobPublicKey: string; aliceHolds: string | null; bobHolds: string | null; aliceHasBobs: boolean; bobHasAlices: boolean };
    let d = await raw<Data>(page, 'nv-raw');
    expect(d.contract.startsWith(lab('crypto-lab-fair-exchange/contract/ed25519/v1').toString('hex'))).toBe(true);
    expect(ed(d.alicePublicKey, d.contract, d.bobHolds)).toBe(true);
    expect(d.aliceHolds).toBeNull();
    await expect(page.locator('#nv-out .verdict[data-verdict="unfair"]')).toContainText('UNFAIR');
    await expect(page.locator('#nv-holdings tr[data-holder="alice"]')).toHaveAttribute('data-holds', 'false');
    await page.locator('#nv-second').selectOption('send');
    await page.locator('#nv-run').click();
    await expect(page.locator('#nv-out .verdict[data-verdict="fair"]')).toBeVisible();
    d = await raw<Data>(page, 'nv-raw');
    expect([ed(d.bobPublicKey, d.contract, d.aliceHolds), ed(d.alicePublicKey, d.contract, d.bobHolds)]).toEqual([true, true]);
    await expect(page.locator('#nv-impossible')).toContainText('Even and Yacobi');
  });

  test('retirement and the no-op guard: a changed setting retires the result and says so; re-selecting the same value does not', async ({ page }) => {
    await boot(page, 'dark');
    await expect(page.locator('#nv-out .verdict')).toHaveCount(1);
    await page.locator('#nv-first').selectOption('alice'); // the value already shown
    await expect(page.locator('#nv-out .verdict')).toHaveCount(1);
    await expect(page.locator('#nv-out .evidence-retired')).toHaveCount(0);
    await page.locator('#nv-first').selectOption('bob');
    await expect(page.locator('#nv-out .verdict')).toHaveCount(0);
    await expect(page.locator('#nv-out .evidence-retired')).toContainText('retired');
  });

  test('gradual release: check tags, key streams and signatures recomputed with node:crypto; the lead is one bit and the work exactly doubles', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Gradual release/);
    await expect(page.locator('#gr-out .verdict[data-verdict="one-bit"]')).toBeVisible({ timeout: 30_000 });
    type S = { missing: number; worstCase: number; ran: boolean; tried: number; found: number | null; holds: boolean };
    type Data = { n: number; aliceKey: number; bobKey: number; bobReceived: number[]; aliceReceived: number[]; lead: number; aliceTag: string; bobTag: string; aliceCiphertext: string; bobCiphertext: string; contract: string; alicePublicKey: string; bobPublicKey: string; bobSearch: S; aliceSearch: S };
    const d = await raw<Data>(page, 'gr-raw');
    const tag = (k: number) => createHash('sha256').update(Buffer.concat([lab('crypto-lab-fair-exchange/gradual/tag/v1'), u32(k)])).digest('hex');
    const open = (ct: string, k: number) => { const pad = createHash('sha512').update(Buffer.concat([lab('crypto-lab-fair-exchange/gradual/pad/v1'), u32(k)])).digest(); return Buffer.from(hex(ct).map((b, i) => b ^ pad[i])).toString('hex'); };
    expect([tag(d.aliceKey), tag(d.bobKey)]).toEqual([d.aliceTag, d.bobTag]);
    expect(ed(d.alicePublicKey, d.contract, open(d.aliceCiphertext, d.aliceKey))).toBe(true);
    expect(ed(d.bobPublicKey, d.contract, open(d.bobCiphertext, d.bobKey))).toBe(true);
    // Defaults: Bob stops after 14 of 24 of Alice's bits, so he has sent 13.
    expect([d.n, d.bobReceived.length, d.aliceReceived.length]).toEqual([24, 14, 13]);
    expect(d.bobReceived).toEqual(Array.from({ length: 14 }, (_, j) => (d.aliceKey >>> (23 - j)) & 1));
    expect(d.aliceReceived).toEqual(Array.from({ length: 13 }, (_, j) => (d.bobKey >>> (23 - j)) & 1));
    expect([d.bobSearch.missing, d.aliceSearch.missing, d.bobSearch.worstCase, d.aliceSearch.worstCase, d.lead]).toEqual([10, 11, 1024, 2048, 1]);
    expect([d.bobSearch.found, d.aliceSearch.found]).toEqual([d.aliceKey, d.bobKey]);
    // The tries a search makes are the low bits of the key plus one: it counts up from the known prefix.
    expect(d.bobSearch.tried).toBe((d.aliceKey % 1024) + 1);
    expect(d.aliceSearch.tried).toBe((d.bobKey % 2048) + 1);
    await expect(page.locator('#gr-out')).toContainText('Alice’s worst-case search is 2× Bob’s');
    // Review F3: the one-bit verdict states its conditions.
    await expect(page.locator('#gr-out .verdict')).toContainText('provided Bob’s lock matches his commitments');
    await expect(page.locator('#gr-conditional')).toHaveAttribute('data-linked', 'true');
    await expect(page.locator('#gr-bob-has li[data-bit]:not([data-bit="missing"])')).toHaveCount(14);
    await expect(page.locator('#gr-alice-has li[data-bit]:not([data-bit="missing"])')).toHaveCount(13);
  });

  test('gradual release fails closed: a false bit against a commitment stops Alice; without commitments false bits pass and she holds none of Bob’s', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Gradual release/);
    await page.locator('#gr-lies').check();
    await page.locator('#gr-run').click();
    await expect(page.locator('#gr-stopped')).toBeVisible({ timeout: 30_000 });
    await expect(page.locator('#gr-checks [data-check="alice-checks-1"]')).toHaveAttribute('data-ok', 'false');
    await page.locator('#gr-committed').uncheck();
    await page.locator('#gr-run').click();
    await expect(page.locator('#gr-out .verdict[data-verdict="unfair"]')).toBeVisible({ timeout: 30_000 });
    const d = await raw<{ aliceReceived: number[]; bobKey: number; lead: number }>(page, 'gr-raw');
    expect(d.aliceReceived.every((b, j) => b !== ((d.bobKey >>> (23 - j)) & 1))).toBe(true);
    expect(d.lead).toBe(14);
    await expect(page.locator('#gr-alice-has li[data-true="false"]')).toHaveCount(13);
  });

  test('optimistic exchange, honest path: escrows and signatures re-checked with pairings written here; the TTP received nothing', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Optimistic exchange/);
    await expect(page.locator('#op-out .verdict[data-verdict="both-hold"]')).toBeVisible({ timeout: 60_000 });
    const d = await raw<Exchange>(page, 'op-raw');
    expect(Fp12.eql(bls.pairing(G1.fromHex(d.ttpG1Key), G2.BASE), bls.pairing(G1.BASE, G2.fromHex(d.ttpG2Key)))).toBe(true);
    expect(vesOk(d.alicePublicKey, d.contract, d.ttpG2Key, d.escrows.alice)).toBe(true);
    expect(vesOk(d.bobPublicKey, d.contract, d.ttpG2Key, d.escrows.bob)).toBe(true);
    // An escrow is not a signature: ω alone does not verify.
    expect(blsOk(d.alicePublicKey, d.contract, d.escrows.alice.omega)).toBe(false);
    expect([blsOk(d.bobPublicKey, d.contract, d.aliceHolds), blsOk(d.alicePublicKey, d.contract, d.bobHolds)]).toEqual([true, true]);
    expect([d.ttpReceived, d.ttpSeen.length, d.transcript.map((t) => t.label)]).toEqual([0, 0, ['VES_A', 'VES_B', 'σ_A', 'σ_B']]);
    await expect(page.locator('[data-field="ttp-received"]')).toHaveText('0');
    await expect(page.locator('[data-field="ttp-empty"]')).toBeVisible();
    await expect(page.locator('#op-abuse')).toContainText('✓ it verifies');
  });

  test('optimistic exchange, Alice resolves: the signature she gets verifies as Bob’s; the race “abort first” leaves both empty-handed', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Optimistic exchange/);
    await expect(page.locator('#op-out .verdict')).toBeVisible({ timeout: 60_000 });
    await page.locator('#op-schedule').selectOption('bobWithholds');
    await page.locator('#op-run').click();
    await expect(page.locator('#op-extracted[data-equal="true"]')).toBeVisible({ timeout: 60_000 });
    let d = await raw<Exchange>(page, 'op-raw');
    expect(blsOk(d.bobPublicKey, d.contract, d.aliceHolds)).toBe(true);
    expect(d.ttpReceived).toBe(1);
    expect(d.transcript.map((t) => t.label)).toEqual(['VES_A', 'VES_B', 'σ_A', 'A-resolve', 'resolved']);
    await page.locator('#op-schedule').selectOption('abortThenResolve');
    await page.locator('#op-run').click();
    await expect(page.locator('#op-out .verdict[data-verdict="neither-holds"]')).toContainText('neither', { timeout: 60_000 });
    d = await raw<Exchange>(page, 'op-raw');
    expect([d.aliceHolds, d.bobHolds]).toEqual([null, null]);
    expect(d.transcript.map((t) => t.label)).toEqual(['VES_A', 'abort', 'aborted', 'B-resolve', 'refusedAborted']);
  });

  test('NEGATIVE CLAIM (§4.1d): the TTP unreachable past the deadline — every check green, Bob holds Alice’s signature, Alice holds nothing', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /When the TTP fails/);
    const out = page.locator('#tp-out');
    // 1. Reached through the UI: the fixture button.
    await page.locator('#tp-fixture-offline').click();
    await expect(out.locator('.verdict[data-verdict="all-checks-passed-unfair"]')).toBeVisible({ timeout: 60_000 });
    // 2. Every check the page made is enforced and green.
    const oks = await out.locator('#tp-checks [data-check]').evaluateAll((n) => n.map((e) => `${(e as HTMLElement).dataset.check}:${(e as HTMLElement).dataset.ok}`));
    expect(oks.length).toBeGreaterThanOrEqual(7);
    for (const k of oks) expect(k.endsWith(':true'), k).toBe(true);
    await expect(out.locator('[data-enforced="false"]')).toHaveCount(0);
    await expect(out.locator('.verdict')).toContainText('EVERY CHECK PASSED — AND ONLY BOB HOLDS A SIGNATURE');
    // Re-derived outside the page: Bob's holding is Alice's valid signature; Alice holds nothing.
    const d = await raw<Exchange>(page, 'tp-raw');
    expect(blsOk(d.alicePublicKey, d.contract, d.bobHolds)).toBe(true);
    expect(d.aliceHolds).toBeNull();
    expect(vesOk(d.bobPublicKey, d.contract, d.ttpG2Key, d.escrows.bob)).toBe(true);
    const undelivered = d.transcript.filter((t) => !t.delivered);
    expect(undelivered.map((t) => t.tick)).toEqual([6]);
    expect(d.transcript.at(-1)).toMatchObject({ label: 'refusedClosed', tick: d.deadline + 1 });
    // 3. The limitation is on screen, with the fixture.
    const claim = out.locator('.negative-claim[data-claim="negative"]');
    await expect(claim).toBeVisible();
    await expect(claim).toContainText('The optimistic protocol on this page is fair only if the TTP is honest and reachable before the deadline.');
    await expect(claim).toContainText('Bob ends with Alice’s signature while Alice has nothing');
  });

  test('NEGATIVE CLAIM (§4.1d), fixture (b): a TTP colluding with Bob — every check green, and the same limitation on screen', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /When the TTP fails/);
    const out = page.locator('#tp-out');
    await page.locator('#tp-fixture-colluding').click();
    await expect(out.locator('.verdict[data-verdict="all-checks-passed-unfair"]')).toBeVisible({ timeout: 60_000 });
    await expect(out.locator('#tp-checks [data-ok="false"], [data-enforced="false"]')).toHaveCount(0);
    const d = await raw<Exchange>(page, 'tp-raw');
    expect(blsOk(d.alicePublicKey, d.contract, d.bobHolds)).toBe(true);
    expect(d.aliceHolds).toBeNull();
    expect(d.transcript.map((t) => t.label)).toEqual(['VES_A', 'B-resolve', 'resolved', 'abort', 'aborted']);
    await expect(out.locator('.negative-claim[data-claim="negative"]')).toContainText('fair only if the TTP is honest and reachable before the deadline');
    // The honest TTP, same cheat: fair, and no negative-claim block.
    await page.locator('#tp-ttp').selectOption('honest');
    await page.locator('#tp-run').click();
    await expect(out.locator('.verdict[data-verdict="fair"]')).toBeVisible({ timeout: 60_000 });
    await expect(out.locator('[data-claim="negative"]')).toHaveCount(0);
  });

  // ---- Outside review of 2027-01-01 (docs/review-2027-01-01.md) ----

  test('review F1: a curated attack schedule labels every step that breaks an honest-party rule; an honest schedule has none', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Optimistic exchange/);
    await expect(page.locator('#op-out .verdict')).toBeVisible({ timeout: 60_000 });
    await expect(page.locator('#op-deviating')).toHaveAttribute('data-deviating', 'none');
    await expect(page.locator('#op-transcript .msg-deviation')).toHaveCount(0);
    await page.locator('#op-schedule').selectOption('abortThenResolve');
    await page.locator('#op-run').click();
    await expect(page.locator('#op-out .verdict[data-verdict="neither-holds"]')).toBeVisible({ timeout: 60_000 });
    await expect(page.locator('#op-deviating')).toHaveAttribute('data-deviating', 'bob');
    await expect(page.locator('#op-deviating')).toHaveAttribute('data-bypassed', '1');
    const d = await raw<Exchange>(page, 'op-raw');
    // Re-derived from the honest rules: Bob never sent VES_B, so his resolve is the one deviation.
    const sentVesB = d.transcript.some((t) => t.label === 'VES_B');
    expect(sentVesB).toBe(false);
    expect(d.transcript.filter((t) => t.deviation).map((t) => `${t.from}:${t.label}`)).toEqual(['bob:B-resolve']);
    await expect(page.locator('#op-transcript li[data-label="B-resolve"] .msg-deviation')).toContainText('Bob resolves only after sending VES_B');
  });

  test('review F2: recoverable, collected in time, and expired — the deadline governs collecting a deposit', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Optimistic exchange/);
    await expect(page.locator('#op-out .verdict')).toBeVisible({ timeout: 60_000 });
    type D = Exchange & { outcome: string; entitlement: { who: string; until: number } | null; judgedAt: number };
    await page.locator('#op-schedule').selectOption('bobResolves');
    await page.locator('#op-run').click();
    const v = page.locator('#op-out .verdict[data-verdict="recoverable"]');
    await expect(v).toBeVisible({ timeout: 60_000 });
    let d = await raw<D>(page, 'op-raw');
    // Bob holds Alice's valid signature (pairing written here); Alice holds nothing; the entitlement runs to the deadline.
    expect(blsOk(d.alicePublicKey, d.contract, d.bobHolds)).toBe(true);
    expect(d.aliceHolds).toBeNull();
    expect(d.entitlement).toEqual({ who: 'alice', until: d.deadline });
    expect(d.judgedAt).toBeLessThanOrEqual(d.deadline);
    await expect(v).toContainText(`until tick ${d.deadline}`);
    await expect(page.locator('#op-deadline')).toContainText('collecting a deposit already on record');
    await page.locator('#op-schedule').selectOption('bobResolvesAliceCollects');
    await page.locator('#op-run').click();
    await expect(page.locator('#op-out .verdict[data-verdict="both-hold"]')).toBeVisible({ timeout: 60_000 });
    d = await raw<D>(page, 'op-raw');
    expect([blsOk(d.bobPublicKey, d.contract, d.aliceHolds), blsOk(d.alicePublicKey, d.contract, d.bobHolds)]).toEqual([true, true]);
    expect(d.transcript.at(-1)?.label).toBe('resolved');
    await page.locator('#op-schedule').selectOption('bobResolvesAliceLate');
    await page.locator('#op-run').click();
    await expect(page.locator('#op-out .verdict[data-verdict="unfair"]')).toBeVisible({ timeout: 60_000 });
    d = await raw<D>(page, 'op-raw');
    expect(d.transcript.at(-1)).toMatchObject({ label: 'refusedClosed', tick: d.deadline + 1 });
    expect([d.entitlement, d.aliceHolds]).toEqual([null, null]);
    expect(blsOk(d.alicePublicKey, d.contract, d.bobHolds)).toBe(true);
  });

  test('review F3: a lock that does not match its commitments — every commitment check green, and Alice’s search opens nothing', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Gradual release/);
    await expect(page.locator('#gr-out .verdict')).toBeVisible({ timeout: 30_000 });
    await page.locator('#gr-fixture-mismatched').click();
    await expect(page.locator('#gr-out .verdict[data-verdict="unlinked"]')).toBeVisible({ timeout: 30_000 });
    const oks = await page.locator('#gr-checks [data-check]').evaluateAll((n) => n.map((e) => (e as HTMLElement).dataset.ok));
    expect(oks.length).toBe(48);
    expect(oks.every((o) => o === 'true')).toBe(true);
    type D = { bobKey: number; bobCommittedKey: number; bobTag: string; bobCiphertext: string; contract: string; bobPublicKey: string; aliceReceived: number[]; bobLockLinked: boolean };
    const d = await raw<D>(page, 'gr-raw');
    const tag = (k: number) => createHash('sha256').update(Buffer.concat([lab('crypto-lab-fair-exchange/gradual/tag/v1'), u32(k)])).digest('hex');
    const open = (ct: string, k: number) => { const pad = createHash('sha512').update(Buffer.concat([lab('crypto-lab-fair-exchange/gradual/pad/v1'), u32(k)])).digest(); return Buffer.from(hex(ct).map((b, i) => b ^ pad[i])).toString('hex'); };
    expect(d.aliceReceived).toEqual(Array.from({ length: 24 }, (_, j) => (d.bobCommittedKey >>> (23 - j)) & 1));
    expect(tag(d.bobCommittedKey)).toBe(d.bobTag);
    expect(ed(d.bobPublicKey, d.contract, open(d.bobCiphertext, d.bobCommittedKey))).toBe(false);
    expect(ed(d.bobPublicKey, d.contract, open(d.bobCiphertext, d.bobKey))).toBe(true);
    expect(d.bobLockLinked).toBe(false);
    await expect(page.locator('#gr-out .verdict')).toContainText('EVERY COMMITMENT CHECK PASSED');
    await expect(page.locator('#gr-conditional')).toContainText('The one-bit lead is conditional.');
  });

  test('review F4: the pairing check is scoped to escrow validity, and the assumptions the page does not build are listed', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Optimistic exchange/);
    await expect(page.locator('#op-out .verdict')).toBeVisible({ timeout: 60_000 });
    const scope = page.locator('#op-scope');
    await expect(scope).toContainText('That an escrow is valid');
    await expect(scope).toContainText('It is not a proof that the exchange is fair, and the protocol is not abuse-free.');
    const items = await page.locator('#op-assumptions li').allTextContents();
    expect(items.map((t) => t.split(':')[0])).toEqual(['Authenticated identities', 'Authenticated, resilient channels', 'Persistent, atomic records', 'Availability', 'Honesty of the TTP, and of every party not named as deviating.']);
    expect(await page.locator('main').textContent()).not.toContain('follow Asokan, Shoup and Waidner');
  });
});
