# Accuracy findings — Fair Exchange

Checked 2026-12-31 against the sources read (see `docs/doi-verification.json`). Each row: the claim on the page, the
source section it rests on, and the disposition.

| Claim | Source section | Finding | Disposition |
|---|---|---|---|
| "No deterministic protocol, without the participation of a third party, can ensure that one party cannot obtain the other's signature without yielding its own" (exhibit 01) | EGL 1983 §1, reporting Even and Yacobi, TR #175 (1980) | EGL state this about a protocol with their properties (1) and (2). The page attributes it to Even and Yacobi *as EGL report it*; the technical report itself was not read. | No change: phrased as a report. |
| The roadmap's suggestion to cite Pagnia–Gärtner 1999 for impossibility | — | No DOI; no official URL found on 2026-12-31. | Not cited (blocked on an official source). |
| Gradual release: the stopper is ahead by at most one bit per key | EGL 1983 §5 ("his advantage over Y is at most one bit per key") and §4 step (4) | EGL also note that releasing one bit per message (rather than one bit of every key) reduces the advantage further. The page uses one key, so "one bit" is exact. | No change. (2027-01-01: the bound is conditional on a lock that matches its commitments — see review-2027-01-01.md F3.) |
| One bit = a factor of two in search work | arithmetic (2^(m+1) / 2^m) | EGL assume equal computing power for both parties (§2); the threat model says so. | No change. |
| BGLS VES algorithms, "validate before adjudicating", "certified keys" | BGLS 2003 §4.4 | Matches. BGLS's ψ: G2 → G1 does not exist on BLS12-381; the page's dual-group adjudicator key is stated as this lab's adaptation, not the paper's text. | No change. |
| "Not abuse-free in the sense of GJM" | BGLS 2003 §4; GJM 1999 abstract and §2 | BGLS say exactly this about the resulting contract-signing protocol. | No change. |
| Abort blocks later resolves; resolve turns a later abort into a hand-over; only the initiator may abort | ASW 2000 §2.3 | Matches the high-level logic. The page's four-flow VES protocol is its own construction in ASW's abort/resolve style (closest to §10 Protocol F with escrows in place of pre-contracts), not ASW's Protocol E; the page says so and links the workshop that runs Protocol E. | No change. |
| A time limit puts a party who cannot reach the TTP at risk | ASW 2000 §2.2 | ASW: "the time limit may expire before B can reach the trusted third party, and the protocol no longer ensures fairness for B". The page's fixture (a) is the same situation with the roles of the waiting party shifted to Alice. | No change. |
| ASW's model assumes a player can eventually reach the TTP | ASW 2000 §2.3 | Matches. | No change. |
| RFC 8032 and RFC 9380 vectors | RFC 8032 §7.1; RFC 9380 App. J.9.1 | Checked by script against the RFC texts. | No change. |

Blocked for the owner: none.
