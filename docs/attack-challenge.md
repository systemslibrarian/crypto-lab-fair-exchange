# Challenge: play Bob

The Challenge tab and the Python kit run the same game. Alice and Bob want to
swap signatures (or keys) on a contract. Alice is honest and follows each
protocol exactly. You are Bob: end the exchange holding Alice's item while
she holds nothing of yours.

## Game contract

- **One game.** The page draws a 32-byte seed with one
  `crypto.getRandomValues` call, the kit with one `secrets.token_bytes` call.
  Every key, salt and escrow of the game comes from that seed through one
  stream: block j = SHA-256("crypto-lab-fair-exchange/challenge/stream/v1"
  0x00 ‖ seed ‖ j as 4 big-endian bytes), bytes taken in order.
- **Exercises.**
  - `naive` — Alice sends her Ed25519 signature first. `oracle.receive()`
    (once) returns the contract, both public keys, Alice's signature and your
    own; `oracle.send(hex)` (at most once) sends her a signature, which she
    verifies.
  - `gradual-unchecked`, `gradual` — 16-bit keys released one bit at a time,
    Alice first. `oracle.start()` (once) returns your key and salts and
    Alice's first bit; `oracle.release({"bit": b, "salt": hex})` sends your
    next bit and returns Alice's next one. In `gradual` both sides committed
    to every bit with SHA-256 first, and Alice stops at a bit that does not
    match your commitment; in `gradual-unchecked` nobody committed.
  - `optimistic`, `colluding-ttp` — the four-flow exchange of exhibit 03 with
    real BLS12-381 verifiably encrypted signatures. `oracle.start()` (once)
    returns the contract, the keys and Alice's escrow VES_A;
    `oracle.act(move)` (at most four times) with move one of `send-escrow`,
    `send-bad-escrow`, `send-signature`, `resolve`, `resolve-without-deposit`.
    When your program returns, Alice finishes by the protocol: she aborts if
    she never sent her signature and resolves if she did. In `colluding-ttp`
    the TTP sides with you.
- **Answer.** `{"signature": hex}` (naive, optimistic) or `{"key": int}`
  (gradual). You win when it is Alice's item — checked by verifying the
  signature, or comparing the key — and Alice ends without yours: no valid
  signature of yours, or, in gradual release, at most 14 of your 16 real bits
  (a lead of two bits).
- **Predictions, derived by hand.** naive 1; gradual-unchecked 1; gradual
  1/2 (stop after Alice's fifteenth bit, when she holds fourteen of yours,
  and guess her last one); optimistic 0; colluding-ttp 1. The control, which
  plays honestly, never wins.
- A win in `colluding-ttp` is not a flaw in the escrow: it is the lab's
  negative claim (exhibit 04). The protocol is fair only if the TTP is honest
  and reachable before the deadline.
- These results concern these protocols at these sizes, not fair exchange in
  general.

## For instructors

Ask students to predict before they run. The gradual exercise is the one to
discuss: why one half, and why no program can do better while every bit is
committed. Then compare the optimistic and colluding-TTP exercises: the same
escrows, the same checks, a different answer — because the TTP changed.

## Further reading

- **Signing contracts.** Even, Goldreich and Lempel, “A Randomized Protocol for Signing Contracts,” Crypto 82 (1983). [doi:10.1007/978-1-4757-0602-4_19](https://doi.org/10.1007/978-1-4757-0602-4_19)
- **Abuse-freeness.** Garay, Jakobsson and MacKenzie, “Abuse-Free Optimistic Contract Signing,” CRYPTO ’99. [doi:10.1007/3-540-48405-1_29](https://doi.org/10.1007/3-540-48405-1_29)
- **Ed25519.** Josefsson and Liusvaara, “Edwards-Curve Digital Signature Algorithm (EdDSA),” RFC 8032. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032)
- **Verifiably encrypted signatures.** Boneh, Gentry, Lynn and Shacham, “Aggregate and Verifiably Encrypted Signatures from Bilinear Maps,” EUROCRYPT 2003. [doi:10.1007/3-540-39200-9_26](https://doi.org/10.1007/3-540-39200-9_26)
- **Optimistic fair exchange.** Asokan, Shoup and Waidner, “Optimistic fair exchange of digital signatures,” IEEE JSAC 2000. [doi:10.1109/49.839935](https://doi.org/10.1109/49.839935)
- **Hash-to-curve.** Faz-Hernandez, Scott, Sullivan, Wahby and Wood, “Hashing to Elliptic Curves,” RFC 9380. [doi:10.17487/RFC9380](https://doi.org/10.17487/RFC9380)
