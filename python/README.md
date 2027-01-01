# Fair Exchange — Python kit

Play Bob against honest Alice and try to end the exchange holding her item while she holds nothing of yours, in plain Python.

```bash
python run_game.py starters/bob.py --exercise naive
python run_game.py solutions/worked.py --exercise gradual --trials 64
python -m unittest discover -s tests -v
```

Your program defines `def attack(oracle) -> dict:`. The oracle's methods depend on the exercise:

- `naive`: `oracle.receive()` once — the contract, both public keys, Alice's Ed25519 signature and yours — then `oracle.send(hex)` at most once. Return `{"signature": hex}`.
- `gradual-unchecked`, `gradual`: `oracle.start()` once — your 16-bit key and salts, Alice's commitments (in `gradual`), her first bit — then `oracle.release({"bit": b, "salt": hex})` for each of your bits in order; each returns Alice's next bit, `{"stopped": True, ...}` or `{"done": True}`. Return `{"key": int}`.
- `optimistic`, `colluding-ttp`: `oracle.start()` once — the contract, the keys, Alice's escrow — then `oracle.act(move)` at most four times, `move` one of `send-escrow`, `send-bad-escrow`, `send-signature`, `resolve`, `resolve-without-deposit`. When your program returns, Alice finishes by the protocol. Return `{"signature": hex}`.

You win when your answer is Alice's item and she ends without yours (in gradual release: holding at most 14 of your 16 real bits). As on the page, your program runs in a separate Python process and receives an oracle with the exercise's methods and nothing else. A wrong argument, too many calls, a malformed answer, an exception or more than 4 seconds ends the whole run.

## Files

- `labkit/game.py` — the game. The naive and gradual exercises are the page's, byte for byte: the same SHA-256 seed stream, contract encoding, Ed25519 keys and signatures (`labkit/ed25519.py` is RFC 8032's own Python illustration, sharing no code with the page), salts and SHA-256 bit commitments. The optimistic exercises follow the page's TTP and Alice rules exactly, but with 32-byte stand-in tokens for the BLS12-381 signatures and escrows, because the kit has no pairing library.
- `fixtures/cases.json` — ten games the page played, with every oracle call and reply; the tests replay them through the kit. `fixtures/rfc8032.json` — the RFC 8032 §7.1 vectors.
- `starters/bob.py` — a starting point that almost never wins.
- `solutions/worked.py` — take without giving: success 1, 1, 1/2, 0, 1 across naive, gradual-unchecked, gradual, optimistic, colluding-ttp.
- `solutions/control.py` — play honestly: never a win.
