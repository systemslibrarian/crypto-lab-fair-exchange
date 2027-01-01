# Fair Exchange

**Naive swap · gradual release · optimistic TTP · BGLS verifiably encrypted signatures**

Browser-based fair exchange of signatures — naive swap, gradual key release and an optimistic trusted third party side by side, with real Ed25519, BGLS verifiably encrypted BLS12-381 signatures, abort/resolve races, and a TTP that fails while every check stays green

## What It Is

Alice and Bob have agreed a contract and want to swap signatures on it, so that each can hold the other to the deal. Over a network one of them must send first — and whoever sends last can simply stop. Even, Goldreich and Lempel (1983) report Even and Yacobi's result that no deterministic protocol without a third party can prevent this. This lab shows the problem and the two classic answers.

- **Gradual release** (after Even, Goldreich and Lempel): each signature is locked under a key, and the keys are revealed one bit at a time, alternately. A party who stops is at most one bit ahead — a factor of two in the work of guessing the rest — provided each lock really is under the key its commitments name, the commitments are binding and both sides search equally fast. The page's commitments do not check the first condition; a fixture shows a lock that fails it.
- **Optimistic exchange** (in the abort/resolve style of Asokan, Shoup and Waidner): each party first sends an escrow of its signature — the Boneh–Gentry–Lynn–Shacham verifiably encrypted signature on BLS12-381, an ElGamal encryption of a BLS signature under the TTP's key, checked with one pairing equation — then the real signatures. The TTP is needed only if someone stops; when both are honest it receives nothing.

Real: Ed25519 (RFC 8032) and BLS signatures on BLS12-381 with RFC 9380 hash-to-curve, both from `@noble/curves`; the BLS and VES algebra, the gradual release, the TTP's state machine and every check are this lab's own code. Simulated: the network, the clock and the TTP service. **Not production software — a teaching demo.**

## Exhibits

1. **Who goes first?** — Alice and Bob swap real Ed25519 signatures; choose the order and whether the second sends back. Walking away leaves one party with a valid signature and the other with nothing. The impossibility result, as EGL report it.
2. **Gradual release** — 24-bit keys lock each signature; bits are released alternately against SHA-256 commitments. Choose where Bob stops; both sides' remaining searches are counted and, when small enough, run; the found key decrypts a signature real Ed25519 verifies. Switch off the commitments and let Bob lie — or let him lock his signature under a different key from the one he commits to: every commitment check passes and Alice's search opens nothing.
3. **Optimistic exchange** — four flows with BGLS escrows; schedules for the honest path (TTP contacted 0 times), Bob withholding (Alice resolves; the extracted signature is byte-identical to Bob's), Alice aborting, both abort/resolve races, a bad escrow, and Bob resolving early (recoverable; collected in time; expired). Honest parties are held to the protocol's rules; a curated attack schedule names its deviating party and marks each step that breaks a rule. Outcomes are four: both hold, neither holds, recoverable (a deposit waits at the TTP until the deadline) and unfair. A passing pairing check proves an escrow valid — not the exchange fair; the page lists what it assumes and does not build. An outsider verifies Alice's escrow: the protocol is not abuse-free.
4. **When the TTP fails** — the negative claim: a TTP unreachable until after the deadline, or colluding with Bob. Every check passes; Bob holds Alice's signature; Alice holds nothing.
5. **Challenge** — `def attack(oracle) -> dict:` in Python: play Bob against the naive swap, gradual release with and without commitments, and the optimistic exchange with an honest and a colluding TTP.

## When to Use It

- To see why a two-party swap cannot be made fair by ordering alone.
- To see what gradual release buys (a one-bit lead) and what it costs (many rounds, equal computing power assumed).
- To see how verifiably encrypted signatures let a TTP stay out of honest exchanges, and how abort and resolve settle races.
- **Do NOT** read an optimistic protocol as removing trust: it moves it onto the TTP (exhibit 04), and it still assumes authentic keys, authenticated channels and durable, atomic TTP records, none of which this page builds.
- **Do NOT** use this code for real contracts: toy key sizes, no network, no durable TTP storage.

## Live Demo

https://systemslibrarian.github.io/crypto-lab-fair-exchange/

## What Can Go Wrong

Without a third party, the last sender can walk away. Gradual release without a way to check each bit lets a cheater send false bits and collect all of the other side's. A gradual release whose lock is not under the committed key passes every commitment check and yields nothing. With an optimistic TTP, fairness holds only while the TTP is honest, keeps its records and is reachable, and while identities and channels are authentic: a dispute window that closes before the wronged party gets through, or a TTP that sides with one party, leaves one side holding everything with every check green. And a verifiable escrow is evidence an outsider can check — the protocol is not abuse-free.

## Real-World Usage

- Even, Goldreich and Lempel (1983) proposed gradual release for contract signing, with oblivious transfer so that cheating is caught with high probability.
- Asokan, Shoup and Waidner (2000) gave optimistic fair exchange of digital signatures with abort and resolve sub-protocols, and warned that a time limit puts a party who cannot reach the TTP at risk.
- Boneh, Gentry, Lynn and Shacham (2003) built verifiably encrypted signatures from bilinear maps, naming contract signing as the application.

## How to Run Locally

```bash
npm ci
npm run dev          # http://localhost:5173/crypto-lab-fair-exchange/
npm test             # unit tests (Vitest)
npm run test:e2e:all # accessibility gate + claims suite (Playwright, builds first, port 4778)
npm run test:python  # native Python kit and shared fixtures
npm run test:mutations
npm run test:student-mutations
```

## Build & Verify

- **Unit tests (Vitest): 58 tests in 7 files** — RFC 8032 §7.1 Ed25519 vectors (five, including the 1023-byte TEST 1024) and node:crypto re-verification; all five RFC 9380 Appendix J.9.1 BLS12381G1_XMD:SHA-256_SSWU_RO_ hash-to-curve vectors (the longest message 517 bytes) and pairing bilinearity; BLS sign/verify, proof of possession, the adjudicator's two-group key, and the BGLS escrow (verify, adjudicate to exactly H(M)^x, and every refusal); the naive swap; gradual release (encodings recomputed with node:crypto, the n − k / n − k + 1 counts, false bits caught and accepted, the search cap); the optimistic exchange (honest path with 0 TTP messages, A-resolve, abort and resolve races, bad escrows, junk deposits, unsigned aborts, keys without proof of possession, the deadline); the honest-party rules (premature send, post-abort send, failed abort, failed resolve, replayed requests, labelled deviations); the four outcomes (recoverable, collected, expired); the mismatched lock; both negative-claim fixtures and exhibit 04's full grid; the Challenge game, its fail-closed paths and its shared fixtures; the reading list.
- **Native Python kit: 17 tests**, passing on Python 3.13 and 3.14 — the RFC 8032 vectors through RFC 8032's own Python illustration, the seed stream and commitments by hand, ten of the page's games replayed byte for byte (naive, gradual) and move for move (optimistic), the worked program and control, every move sequence against the honest TTP, an oracle that offers the exercise's methods and nothing else in a separate process, caught misuse, answers sent as on the page, async programs, the 4-second limit and the `run_game.py` command.
- **Claims suite (Playwright): 27 tests** — twelve displayed-claim tests that re-derive the page from the evidence each exhibit publishes (Ed25519 with node:crypto; check tags, key streams and decrypted signatures with node:crypto; escrows and signatures with pairing equations written in the test; retirement and the no-op guard; both negative-claim fixtures; the review's labelled deviations, recoverable / collected / expired outcomes, mismatched lock and pairing-check scope), the reading section, and fourteen Challenge tests (identity, exact runs, fail-closed paths, lifecycle, timeout, runtime-load failure, sharing and accessibility states).
- **Accessibility gate: 4 full-drive tests** — axe-core WCAG 2.1 A/AA, arithmetic and non-text contrast, reflow at 380px, scroll-region and focus oracles over every driven state in dark and light.
- **Maintenance controls: 12 tests** on the workflow, pinning and provenance, run before every build; 8 more on the publish request and the runner pin.
- **Mutation ledgers: 44 of 44 killed** — 31 in `scripts/mutate.mjs` (escrow verification without the TTP's factor, adjudication without validation, a wrong μ, abort not blocking resolve, no deposit kept, abort overriding resolve, an uncounted TTP request, a late deadline, a colluding TTP that checks deposits, no proof-of-possession check, aborts signed by anyone, skipped bit commitments, a shifted stop point, a wrong key stream, Ed25519 replaced by a length check, the wrong signing key, both §4.1d bites, an accessibility bite, and twelve from the 2027-01-01 review: a premature send, abort and resolve marked accepted whatever the TTP says, a replay, unlabelled deviations, an ignored deposit, an entitlement past the deadline, an unverified deposit, a search that trusts its key, bits from the lock key, and the pairing-check scope and one-bit conditions removed) and 13 in `mutations/check-student-challenge.mjs` (inverted scorer, Alice's holdings ignored, the lead threshold, the commitment check, a colluding TTP made honest, Alice never resolving, Alice signing before checking, sticky failure, a fifth act, any key answer, a second send, a stuck stream counter, the random source). Evidence in `mutations/observed.json` and `docs/evidence/student-challenge-mutations.json`.
- **Size budget:** every script chunk is budgeted; Ed25519/SHA-2 and BLS12-381 each have their own chunk and budget, and BLS12-381 loads only with exhibits 03–04 or the Challenge.

## Claim-to-evidence table

The full table is in [claims.md](claims.md).

## Negative claim

> The optimistic protocol on this page is fair only if the TTP is honest and reachable before the deadline. When Alice cannot reach it in time, or it sides with Bob, every check passes and Bob ends with Alice's signature while Alice has nothing.

Evidence fixture (exhibit 04, "Fixture (a)"): the TTP is unreachable from tick 4 until after the deadline. Bob takes σ_A and withholds σ_B; Alice's resolve does not get through, and her retry after the deadline is refused with a correctly signed statement. The TTP's keys agree ✓, both keys carry a proof of possession ✓, both escrows pass their pairing checks ✓, σ_A verifies for Bob ✓, the TTP's refusal is signed and agrees with Alice's record ✓ — **EVERY CHECK PASSED — AND ONLY BOB HOLDS A SIGNATURE**. Fixture (b): a TTP colluding with Bob extracts σ_A without taking his deposit and gives Alice a valid abort token.

## Outside review, 2027-01-01

A read-only source review (findings F1–F4) was checked against the code and the sources before anything changed; all four were right or partly right and are fixed. What was checked, what changed and why: [docs/review-2027-01-01.md](docs/review-2027-01-01.md).

## Notes on the brief

No brief existed for this lab; [docs/brief.md](docs/brief.md) was written before the build. DOI checks: [docs/doi-verification.json](docs/doi-verification.json). Accuracy review: [docs/accuracy-findings.md](docs/accuracy-findings.md). Pagnia and Gärtner's 1999 technical report, suggested in the roadmap, is not cited: no DOI and no official URL could be found.

The [Fair Exchange workshop](https://crypto-lab.systemslibrarian.dev/learn/fair-exchange/) in the catalog runs Asokan–Shoup–Waidner's own Protocol E (a Schnorr promise, an RSA-OAEP escrow and a cut-and-choose verifiable escrow). This lab does not repeat it: it builds the pairing-based BGLS escrow instead, and links there.

## Performance

Exhibits 01–02 run in milliseconds; a gradual search of 2^16 candidates takes well under a second. An optimistic run makes fresh BLS12-381 keys and checks every escrow, signature and key with pairings — a few dozen pairings, well under a second on a laptop. The BLS12-381 code loads only with exhibits 03–04 or the Challenge.

## Non-goals

Oblivious transfer and EGL's many-key structure; ASW's Protocol E (see the workshop); abuse-free constructions; multi-party exchange; accountable or threshold TTPs; blockchain exchange; timed commitments; real networks, clocks or TTP services.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Signing contracts.** S. Even, O. Goldreich and A. Lempel, “A Randomized Protocol for Signing Contracts,” Advances in Cryptology: Proceedings of Crypto 82, Springer, 1983, pp. 205–210. [doi:10.1007/978-1-4757-0602-4_19](https://doi.org/10.1007/978-1-4757-0602-4_19). Who goes first?: Reports the result of Even and Yacobi: without the participation of a third party, no deterministic protocol can ensure that one party cannot obtain the other’s signature without yielding its own. The naive swap is the simplest case of it. Gradual release: Step 4 of the protocol releases the keys bit by bit, alternately; the analysis notes that a party who stops then is ahead by at most one bit per key. The paper adds oblivious transfer and many keys so that cheating is caught with high probability — the page uses one key and a commitment per bit instead. Those commitments bind each bit to a key but do not show it is the key that locks the signature, so on the page the one-bit bound is conditional on a consistent lock. Challenge: The gradual exercises: a lead of one bit is the most a party who stops can get, so a cheater’s best is one guessed bit.
- **Optimistic fair exchange.** N. Asokan, V. Shoup and M. Waidner, “Optimistic fair exchange of digital signatures,” IEEE Journal on Selected Areas in Communications 18(4), 2000, pp. 593–610. [doi:10.1109/49.839935](https://doi.org/10.1109/49.839935). Optimistic exchange: Optimistic fair exchange: a third party needed only when a player crashes or cheats, with abort and resolve sub-protocols and a TTP that keeps state. An abort blocks later resolves; a resolve turns a later abort into a hand-over of the deposited signature. When the TTP fails: Explains why a time limit is dangerous: a party who needs the trusted third party and cannot reach it before the limit expires loses fairness. Their protocol instead assumes a player can eventually reach the TTP; this exhibit removes that assumption, and the TTP’s honesty. Challenge: The optimistic exercises: abort and resolve with an honest TTP leave Bob no way to keep Alice’s signature alone.
- **Verifiably encrypted signatures.** Dan Boneh, Craig Gentry, Ben Lynn and Hovav Shacham, “Aggregate and Verifiably Encrypted Signatures from Bilinear Maps,” EUROCRYPT 2003, LNCS 2656, pp. 416–432. [doi:10.1007/3-540-39200-9_26](https://doi.org/10.1007/3-540-39200-9_26). Optimistic exchange: The verifiably encrypted signature used as each escrow: an ElGamal encryption of a BLS signature under the adjudicator’s key, checked by one pairing equation, and opened only by the adjudicator after it checks the escrow is valid. When the TTP fails: The adjudicator can open any valid escrow. Nothing in the escrow limits to whom it hands the signature — which is how a colluding TTP serves Bob with every check passing. Challenge: The escrows Alice and Bob exchange in the optimistic exercises, and the adjudication a colluding TTP misuses.
- **Abuse-freeness.** Juan A. Garay, Markus Jakobsson and Philip MacKenzie, “Abuse-Free Optimistic Contract Signing,” CRYPTO ’99, LNCS 1666, pp. 449–466. [doi:10.1007/3-540-48405-1_29](https://doi.org/10.1007/3-540-48405-1_29). Optimistic exchange: Defines abuse-freeness: no party can prove to an outsider that it has the power to complete or abort the contract. A verifiably encrypted signature lets Bob do exactly that, so this protocol is not abuse-free.
- **Ed25519.** S. Josefsson and I. Liusvaara, “Edwards-Curve Digital Signature Algorithm (EdDSA),” RFC 8032, January 2017. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032). Who goes first?: The Ed25519 signatures the two parties swap. The lab signs and verifies with strict RFC 8032 verification and pins the section 7.1 test vectors. Gradual release: Each locked item is an Ed25519 signature; once a search finds the key, the decrypted signature is checked with real Ed25519 verification.
- **Hash-to-curve.** A. Faz-Hernandez, S. Scott, N. Sullivan, R. S. Wahby and C. A. Wood, “Hashing to Elliptic Curves,” RFC 9380, August 2023. [doi:10.17487/RFC9380](https://doi.org/10.17487/RFC9380). Optimistic exchange: Hash-to-curve for BLS12-381 G1: how the contract becomes the curve point each BLS signature signs. The lab pins all five BLS12381G1_XMD:SHA-256_SSWU_RO_ vectors.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Adaptor Gate](https://systemslibrarian.github.io/crypto-lab-adaptor-gate/)
- [Commit Gate](https://systemslibrarian.github.io/crypto-lab-commit-gate/)
- [OT Gate](https://systemslibrarian.github.io/crypto-lab-ot-gate/)
- [Pairing Gate](https://systemslibrarian.github.io/crypto-lab-pairing-gate/)
- [Byzantine Broadcast](https://systemslibrarian.github.io/crypto-lab-byzantine-broadcast/)
- [Time-Lock Puzzle](https://systemslibrarian.github.io/crypto-lab-time-lock-puzzle/)

<!-- END GENERATED RELATED DEMOS -->

## Challenge and Python kit

The final tab uses the shared Challenge component and self-hosted Pyodide. You are Bob; your Python `attack(oracle)` plays the exercise's protocol against honest Alice and returns `{"signature": hex}` or `{"key": int}`. You win when it is Alice's item and she ends without yours.

- **Naive swap:** keep Alice's signature and send nothing — success 1.
- **Gradual release without commitments:** send false bits and collect all of Alice's — success 1.
- **Gradual release with commitments:** stop one bit early and guess the last — success 1/2.
- **Optimistic exchange, honest TTP:** success 0.
- **Optimistic exchange, colluding TTP:** resolve without a deposit — success 1.

Download `fair-exchange-python-kit.zip` from the panel for `oracle.py`, `run_game.py`, the starter, worked solutions, shared fixtures and native tests. The contract and derivations are in [docs/attack-challenge.md](docs/attack-challenge.md).

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
