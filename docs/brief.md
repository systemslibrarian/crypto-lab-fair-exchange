# Build brief — crypto-lab-fair-exchange

Written 31 December 2026 by the build session, before any code, because no brief for this lab existed in the
2026-11-23 brief set (`LAB-BUILD-GUIDE.md`, "Labs with no brief yet"). Shape copied from
`crypto-lab-byzantine-broadcast-brief.md`. Source of the lab: the owner's roadmap, "labs still to build" #16,
"Swapping signatures so neither side can cheat, with an optimistic trusted third party"; the Master Catalog
cluster holds 32 papers; roadmap note: "The /learn/fair-exchange/ workshop is reading, not a lab".

Binding spec: `audits/_MASTER-TEMPLATE.md` (catalog hub). Where this brief and the template disagree on
build/teach/look/a11y, the template wins.

---

## NEW DEMO BRIEF

- Repo name:         crypto-lab-fair-exchange
- Short name (H1):   Fair Exchange
- Subtitle:          Naive swap · gradual release · optimistic TTP · BGLS verifiably encrypted signatures
- One-liner:         Browser-based fair exchange of signatures — a naive swap where the second mover walks away, Even–Goldreich–Lempel-style gradual key release with its one-bit advantage, and an optimistic protocol whose trusted third party is consulted only on dispute, built on Boneh–Gentry–Lynn–Shacham verifiably encrypted signatures over BLS12-381, with the TTP failures that break it
- Concept to teach:  Two parties cannot swap signatures fairly on their own: whoever sends last can walk away. Gradual release shrinks the cheater's lead to one bit (a factor of two in search work) but never to zero. An optimistic protocol makes the exchange fair by letting a trusted third party settle disputes — so fairness is exactly as good as that party's honesty and availability.
- Primitives/spec:   Ed25519 (RFC 8032) for the naive and gradual exhibits; BLS signatures on BLS12-381 with hash-to-curve BLS12381G1_XMD:SHA-256_SSWU_RO_ (RFC 9380) and the BGLS verifiably encrypted signature (EUROCRYPT 2003 §4.4); SHA-256 / SHA-512 (FIPS 180-4) for commitments and key-stream padding. Protocol logic: Even–Goldreich–Lempel (CRYPTO '82, pub. 1983) step (4); Asokan–Shoup–Waidner (IEEE JSAC 2000) abort / resolve with a stateful TTP; Garay–Jakobsson–MacKenzie (CRYPTO '99) abuse-freeness.
- Level:             advanced
- Accent (--accent): dark `#c9e967` (chartreuse), light variant `#5f7811`. Chosen by a script over the 279 accents in `corpus/labs.jsonl` of the catalog hub on 2026-12-31: its nearest catalog accent (`crypto-lab-pseudorandom-code`) is ~50 RGB units away, and ≥7:1 against the page background. Light variant: white text on it 5.0:1, against the top bar `#0b1512` 3.7:1.
- Favicon emoji:     🤝
- In scope:          see SCOPE
- Non-goals:         see SCOPE

GitHub "About" line (house style): "Browser-based fair exchange of signatures — naive swap, gradual key release and an optimistic trusted third party side by side, with real Ed25519, BGLS verifiably encrypted BLS12-381 signatures, abort/resolve races, and a TTP that fails while every check stays green"

---

## PRE-FLIGHT (done 2026-12-31)

1. Repo `systemslibrarian/crypto-lab-fair-exchange` exists empty (given).
2. Catalog hub searched (`CATALOG.md`, `learn/`). What exists:
   - `learn/fair-exchange/` — a **reading workshop** ("Who has to go first?") that already runs the full ASW
     Protocol E (Schnorr promise, RSA-OAEP escrow, 16-round cut-and-choose verifiable escrow, abort/B-resolve/A-resolve,
     lost-state control). **This lab does not repeat Protocol E.** It links to the workshop for it and builds a
     different escrow: the BGLS pairing-based verifiably encrypted signature, which needs no cut-and-choose.
   - `games/the-digital-trade/` — introductory escrow puzzle (linked).
   - Adaptor Gate (`crypto-lab-adaptor-gate`) — atomic swaps and PTLCs by Schnorr adaptor signatures (linked, not repeated).
   - Commit Gate (`crypto-lab-commit-gate`) — commitments in depth (linked; this lab uses hash commitments only as a tool).
   - OT Gate (`crypto-lab-ot-gate`) — oblivious transfer, which EGL use and this lab replaces (linked).
   - Time-Lock Puzzle (`crypto-lab-time-lock-puzzle`) and Pairing Gate (`crypto-lab-pairing-gate`) — neighbours.
   - No lab named contract, escrow or timestamp-based exchange was found beyond these; Timestamp Chain is about
     timestamping, not exchange.
3. Port 4778 (assigned by the owner's session; 4766 is the reference lab's).

---

## SOURCES (each read in the owner's library copy unless marked)

| Paper ID | Source | DOI / URL | Used for |
|---|---|---|---|
| CL29763 | S. Even, O. Goldreich, A. Lempel, "A Randomized Protocol for Signing Contracts", Advances in Cryptology: Proceedings of Crypto 82, Springer 1983, 205–210 | 10.1007/978-1-4757-0602-4_19 | §1: reports that Even and Yacobi (TR #175, 1980) showed no deterministic protocol without a third party can give property (2); §4 step (4) gradual bit release; §5 "advantage ... at most one bit per key" |
| CL10891 | N. Asokan, V. Shoup, M. Waidner, "Optimistic fair exchange of digital signatures", IEEE JSAC 18(4), 2000 | 10.1109/49.839935 | §2.2: a VES protocol with a time limit puts B at risk if the TTP is unreachable before it expires; §2.3: abort / resolve sub-protocols; TTP keeps state; assumption "a player can eventually reach the trusted third party"; §10 Protocol F abort/resolve rules |
| EP2002-0175 | D. Boneh, C. Gentry, B. Lynn, H. Shacham, "Aggregate and Verifiably Encrypted Signatures from Bilinear Maps", EUROCRYPT 2003, LNCS 2656 | 10.1007/3-540-39200-9_26 | §4.4 VESigCreate/Verify/Adjudicate; adjudicator must validate first and adjudicate only certified keys; §4 "not abuse-free in the sense of [GJM]" |
| CL23166 | J. A. Garay, M. Jakobsson, P. MacKenzie, "Abuse-Free Optimistic Contract Signing", CRYPTO '99, LNCS 1666 | 10.1007/3-540-48405-1_29 | abuse-freeness definition (§2) |
| — | RFC 8032 (Ed25519) | 10.17487/RFC8032 | §7.1 KATs |
| — | RFC 9380 (hash-to-curve) | 10.17487/RFC9380 | Appendix J.9.1 BLS12381G1_XMD:SHA-256_SSWU_RO_ KATs |

Not cited: Pagnia and Gärtner's 1999 Darmstadt technical report (TUD-BS-1999-02). No official URL could be found
(searched 2026-12-31) and no DOI exists, so the rule "verified in OpenAlex or an official source" excludes it. The
impossibility statement on the page therefore rests on what EGL §1 report about Even and Yacobi, phrased as a report.
The ASW EUROCRYPT '98 extended abstract is not cited: the lab follows the journal version, which was read.

---

## FACTS (tests are written from these, not from the implementation)

1. **Impossibility (EGL §1):** EGL state that Even and Yacobi showed no *deterministic* contract-signing protocol
   with properties (1) honest completion and (2) "Y cannot obtain X's signature without yielding his own" exists
   without a third party. The page says exactly that, attributed, and does not extend it.
2. **Gradual release (EGL §4 step 4, §5):** keys are disclosed one bit at a time, alternately; stopping gives the
   stopper an advantage of at most one bit per key. One bit of key = a factor of two in exhaustive-search work.
   EGL check disclosed bits against the half of the keys they obtained by oblivious transfer; this page replaces
   that with a salted SHA-256 commitment to every bit (a declared simplification) and has one key per party.
3. **BGLS VES (§4.4):** h = H(M) ∈ G1, σ = h^x; r random; μ = g1^r, σ' = (v'_1)^r; ω = σ·σ'. Verify:
   e(ω, g2) = e(h, v)·e(μ, v'). Adjudicate (after validating): σ = ω / μ^{x'}. Because BLS signatures are
   deterministic, the adjudicated σ is byte-identical to the one the signer would have sent.
   Type-3 adaptation: BGLS assume an efficient ψ: G2 → G1; BLS12-381 has none, so the adjudicator publishes
   v'_1 = g1^{x'} as well and everyone checks e(v'_1, g2) = e(g1, v') before use.
4. **Abort / resolve (ASW §2.3, §10 Protocol F):** abort blocks later resolves; a resolve blocks a later abort,
   which instead returns the deposited signature; only the initiator may abort. The TTP keeps per-transaction state.
5. **Not abuse-free (BGLS §4, GJM §2):** a valid VES lets the holder convince an outsider that the signer is
   committed. The page runs that outsider's pairing check.
6. **Time limit risk (ASW §2.2):** with a time limit, a party who needs the TTP and cannot reach it before the
   limit loses fairness.

7. **Honest-party rules (ASW §2.3; added 2027-01-01, review F1):** B sends his escrow only after checking A's;
   A sends her signature only on a checked escrow from B, else aborts; A may abort only before sending it and
   resolves only after; B resolves only after sending his escrow; after the TTP answers, a party stops. The page
   adds: Alice does not send σ_A past the deadline, and nobody repeats an answered request.
8. **Outcomes (review F2):** both hold, neither holds, recoverable (one holds; the TTP's record holds a valid
   deposit for the other, collectable before the deadline), unfair. The deadline governs every TTP service,
   including collecting a deposit.
9. **Gradual release is conditional (review F3):** bit commitments bind the released bits to a committed key, not
   to the key the signature is locked under; the one-bit lead needs a consistent lock, binding commitments and
   equal search power. EGL get the link from oblivious transfer, which this page leaves out.

---

## SCOPE — exhibits in order

1. **Who goes first?** Alice and Bob each hold an Ed25519 signature on the same contract. Alice sends first; Bob
   can send back or walk away. Real verification on both sides; the impossibility statement (Fact 1).
2. **Gradual release.** Each party encrypts its Ed25519 signature under a 24-bit key (SHA-512 key stream; the
   key's SHA-256 check tag is public), commits to every key bit, then the keys are released bit by bit, alternately.
   Choose where the cheater stops; both sides' remaining search is counted (2^missing) and, when small enough,
   actually run, the found key decrypts a signature that real Ed25519 verifies. Toggle: bit commitments on/off, and
   a cheater who sends wrong bits.
3. **Optimistic exchange.** BLS12-381 keys with a proof of possession, a TTP (adjudicator) key in G1 and G2.
   Four flows: VES_A, VES_B, σ_A, σ_B. Schedules: honest (TTP contacted 0 times, its record empty); Bob stops after
   σ_A → Alice resolves; Alice aborts before VES_B; abort-then-resolve race; resolve-then-abort race. Outsider
   check (abuse-freeness).
4. **When the TTP fails (negative claim).** Two fixtures: TTP offline until past the deadline; TTP colluding with
   Bob. Every check green, one party holds the other's signature, the other holds nothing.
5. **Challenge** (Python): play Bob.

Non-goals (stated on the page and in the README): oblivious transfer and EGL's n-key probabilistic structure; ASW
Protocol E's verifiable escrow (the workshop has it); abuse-free constructions (GJM private contract signatures);
multi-party exchange; accountable-TTP contract signing; real networks, clocks or TTP services; blockchain
exchange; timed commitments.

---

## INVARIANTS

1. Every signature is real (Ed25519 by @noble/curves, strict RFC 8032 verification; BLS12-381 by @noble/curves
   pairing and RFC 9380 hash-to-curve). Every verdict comes from running a check.
2. The TTP validates a VES before adjudicating and accepts only keys registered with a valid proof of possession.
3. TTP state per transaction is one of: none, aborted, resolved (with deposits). Abort and resolve are mutually
   exclusive; the honest TTP never outputs both.
4. On the honest path the TTP receives zero messages and its view is empty.
5. Holdings are computed by verifying what each party holds, never by a flag.

## EDGE CASES (each fails closed, with a named test)

- VES that fails the pairing equation: refused by Bob and by the TTP.
- Resolve with a deposit that is not a valid signature: refused.
- Resolve for an unregistered key or a key without a valid proof of possession: refused.
- Abort requested by anyone but the initiator: refused.
- Request after the deadline: refused (the fixture's failure).
- Gradual: a bit opening that does not match its commitment stops the exchange.
- Malformed hex / wrong lengths: "not valid", never an exception in the UI.

## EXTENSION SEAMS (`// [extension] point`, not built)

Threshold adjudication (several TTPs); an abuse-free variant; a timed-release (time-lock) fallback.

---

## ACCEPTANCE CHECKS — derived independently

A. RFC 8032 §7.1 vectors (5, including the 1023-byte TEST 1024) — KATs; every lab signature re-verified with node:crypto.
B. RFC 9380 J.9.1: all five BLS12381G1_XMD:SHA-256_SSWU_RO_ vectors (msg "", "abc", "abcdef0123456789",
   q128_…, a512_… — the last exceeds one SHA-256 block), P.x and P.y.
C. BGLS: for random keys, VESigVerify accepts; Adjudicate returns σ equal to h^x computed directly; a VES under the
   wrong key / message / adjudicator is rejected; bilinearity e(aP, bQ) = e(P, Q)^{ab} as an independent check.
D. Gradual: with n-bit keys and a stop after the cheater has received k bits and sent k−1, missing counts are
   n−k and n−k+1 (hand arithmetic); worst-case work 2^(n−k) vs 2^(n−k+1); ratio exactly 2.
E. Protocol outcomes (hand-derived from ASW's rules): honest → both hold, TTP messages 0; Bob stops after σ_A →
   A-resolve gives Alice σ_B; abort first → later resolve refused, neither holds the other's signature;
   resolve first → later abort returns σ_B to Alice.
F. Challenge best success (hand-derived): naive 1, gradual-unchecked 1, gradual 1/2, optimistic 0, colluding-ttp 1.
G. (review F1) An honest party refuses a premature send, a post-abort send and a replayed request, changing
   nothing; a refused abort is REFUSED, an undelivered one REQUESTED; a refused resolve leaves the party holding
   nothing; the curated schedules that bypass a rule are exactly abortThenResolve, resolveThenAbort, badVes and
   the collusion fixture, and each bypass is labelled.
H. (review F2) Bob resolves at tick 3 → RECOVERABLE until tick 10; Alice aborts at tick 7 → the hand-over, both
   hold, σ_B byte-identical to H(M)^x_B; Alice aborts at tick 11 → refusedClosed, unfair.
I. (review F3) With a mismatched lock and full release, all 2n commitment checks pass, the search finds the
   committed key in one try, and the opened bytes are not a valid Ed25519 signature; the true key opens Bob's.
J. (review F4) The page scopes the pairing check to escrow validity and lists the five assumptions.

## MUTATIONS (break the mechanism behind each verdict)

VES verify drops the e(μ, v') factor; adjudication skips the validity check; abort no longer blocks resolve;
resolve no longer stores the deposit; A-resolve ignores an abort; bit-commitment check skipped; stop-point
missing-count off by one; Ed25519 verification replaced by a length check; TTP counts its messages wrongly;
deadline comparison inverted; Challenge win check ignores Alice's holdings; Challenge gradual lead threshold off by one.
Added 2027-01-01 (review): a premature send allowed; abort / resolve marked accepted whatever the TTP says; a
replay allowed; deviations unlabelled; the deposit ignored in the outcome; an entitlement outliving the deadline;
an unverified deposit recorded; the gradual search trusting the key it finds; released bits from the lock key;
the pairing-check scope and the one-bit conditions removed from the page.

---

## NEGATIVE CLAIM (§4.1d)

**"The optimistic protocol on this page is fair only if the TTP is honest and reachable before the deadline. When
Alice cannot reach it in time, or it sides with Bob, every check passes and Bob ends with Alice's signature while
Alice has nothing."**

Fixture: exhibit 04. (a) TTP offline past the deadline: VES_A ✓, VES_B ✓, σ_A verifies for Bob ✓, the TTP's
refusal is correctly signed ✓ — `EVERY CHECK PASSED — AND ONLY BOB HOLDS A SIGNATURE`. (b) Colluding TTP: the
same verdict by a different route. The three §4.1d assertions go in `e2e/claims.spec.ts`.

---

## CARD METADATA (for the catalog session)

Title: Fair Exchange. Category: PROTOCOLS (also SIGNATURES). Level: advanced. Chips: Ed25519, BLS12-381,
BLS signatures, hash-to-curve, SHA-256. Accent #c9e967. Challenge kind: Recover.

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
