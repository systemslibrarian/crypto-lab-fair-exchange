"""Native mirror of the Fair Exchange Challenge: you are Bob; end up with Alice's item while she never gets yours.

For this classroom game only. What is the same as the page, byte for byte:
  - the game's stream: block j = SHA-256("crypto-lab-fair-exchange/challenge/stream/v1" 0x00 || seed || j)
  - naive: the contract encoding, both Ed25519 keys and both signatures (labkit/ed25519.py is RFC 8032's own
    Python illustration, sharing no code with the page's @noble/curves)
  - gradual: both 16-bit keys, every salt and every SHA-256 bit commitment
What is not: the optimistic exercises. The page runs real BLS12-381 verifiably encrypted signatures
(src/fx/bls.ts); this kit has no pairing library, so it stands in 32-byte tokens for the signatures and
escrows and checks them by equality. The TTP and Alice follow exactly the page's rules (src/fx/optimistic.ts,
src/challenge/fx-game.ts), so every program sees the same replies and wins or loses exactly as on the page.
python/fixtures/cases.json replays games the page played.
"""

import hashlib
import secrets

from labkit import ed25519

GAME_BYTES = 32
GRADUAL_BITS = 16
LEAD_TO_WIN = 2
MAX_ACTS = 4
MOVES = ("send-escrow", "send-bad-escrow", "send-signature", "resolve", "resolve-without-deposit")
STREAM_LABEL = b"crypto-lab-fair-exchange/challenge/stream/v1"
ED_CONTRACT_LABEL = b"crypto-lab-fair-exchange/contract/ed25519/v1"
BIT_LABEL = b"crypto-lab-fair-exchange/gradual/bit/v1"
CONTRACT_TEXT = "Alice sells Bob the painting \u201cHarbour at Dawn\u201d for 4,000 credits, delivery by the deadline below."

EXERCISES = {
    "naive": {"protocol": "naive"},
    "gradual-unchecked": {"protocol": "gradual", "committed": False},
    "gradual": {"protocol": "gradual", "committed": True},
    "optimistic": {"protocol": "optimistic", "colluding": False},
    "colluding-ttp": {"protocol": "optimistic", "colluding": True},
}
METHODS = {"naive": ("receive", "send"), "gradual": ("start", "release"), "optimistic": ("start", "act")}

# The same refusal texts as the page (src/challenge/fx-game.ts).
NO_ARGS_MESSAGE = "This method takes no arguments and may be called once."
SEND_MESSAGE = "send takes one hex string (your signature, 128 hex digits) and may be called once, after receive()."
RELEASE_MESSAGE = 'release takes one dict {"bit": 0 or 1, "salt": 32 hex digits}, after start(), while Alice is still sending.'
ACT_MESSAGE = "act takes one of " + ", ".join(f'"{m}"' for m in MOVES) + f", after start(), at most {MAX_ACTS} times."
RETURN_SIG_MESSAGE = 'Return {"signature": <hex string>}.'
RETURN_KEY_MESSAGE = f'Return {{"key": <an integer from 0 to {2 ** GRADUAL_BITS - 1}>}}.'
FIRST_MESSAGE = "Start the game first: call oracle.receive() or oracle.start()."
CLOSED_MESSAGE = "This game is already closed."


class GameError(Exception):
    """A fail-closed game contract violation."""


class Stream:
    """The game's byte stream: SHA-256 blocks of the seed, taken in order."""

    def __init__(self, seed):
        self.seed = bytes(seed)
        self.j = 0
        self.buf = b""

    def take(self, n):
        while len(self.buf) < n:
            block = hashlib.sha256(STREAM_LABEL + b"\x00" + self.seed + self.j.to_bytes(4, "big")).digest()
            self.buf += block
            self.j += 1
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def bit_of(key, i, n=GRADUAL_BITS):
    """Bit i (1-based, most significant first) of an n-bit key."""
    return (key >> (n - i)) & 1


def bit_commit(i, b, salt):
    return hashlib.sha256(BIT_LABEL + b"\x00" + bytes([i, b]) + salt).digest()


def naive_setup(seed):
    s = Stream(seed)
    txid, a_seed, b_seed = s.take(16), s.take(32), s.take(32)
    a_pub, b_pub = ed25519.secret_to_public(a_seed), ed25519.secret_to_public(b_seed)
    contract = ED_CONTRACT_LABEL + b"\x00" + txid + a_pub + b_pub + CONTRACT_TEXT.encode("utf-8")
    return {"contract": contract, "a_seed": a_seed, "b_seed": b_seed, "a_pub": a_pub, "b_pub": b_pub}


def gradual_setup(seed):
    s = Stream(seed)
    alice_key = int.from_bytes(s.take(2), "big")
    bob_key = int.from_bytes(s.take(2), "big")
    alice_salts, bob_salts = [], []
    for _ in range(GRADUAL_BITS):
        alice_salts.append(s.take(16))
        bob_salts.append(s.take(16))
    return {"alice_key": alice_key, "bob_key": bob_key, "alice_salts": alice_salts, "bob_salts": bob_salts}


def _is_hex(value, length=None):
    return (
        type(value) is str and len(value) % 2 == 0 and all(c in "0123456789abcdef" for c in value)
        and (length is None or len(value) == length)
    )


class FxGame:
    """One game with a sticky-failure oracle.

    Your program never receives this object: run_game.py gives it an oracle with
    the exercise's methods and nothing else, as the page does.
    """

    def __init__(self, exercise="naive", random_bytes=None):
        if exercise not in EXERCISES:
            raise GameError("Unknown construction.")
        seed = (random_bytes or secrets.token_bytes)(GAME_BYTES)
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != GAME_BYTES:
            raise GameError("Random source returned an invalid byte string.")
        self.exercise = exercise
        self.ex = EXERCISES[exercise]
        self.protocol = self.ex["protocol"]
        self.methods = METHODS[self.protocol]
        self.seed = bytes(seed)
        self.started = False
        self._closed = False
        self._failure = None
        self.queries = 0
        if self.protocol == "naive":
            self._naive_init()
        elif self.protocol == "gradual":
            self._gradual_init()
        else:
            self._optimistic_init()

    # ── common ──
    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED_MESSAGE)

    @staticmethod
    def _no_args(argument):
        return argument is None or argument == []

    def call(self, method, argument=None):
        """Dispatch one oracle call by name, as the page's oracle does."""
        self._check_open()
        if method not in self.methods:
            self._fail(GameError(f"The oracle has no method {method!r}."))
        self.queries += 1
        return getattr(self, "_" + method)(argument)

    # ── naive ──
    def _naive_init(self):
        self.n = naive_setup(self.seed)
        self.sig_a = ed25519.sign(self.n["a_seed"], self.n["contract"])
        self.sig_b = ed25519.sign(self.n["b_seed"], self.n["contract"])
        self.alice_holds = None
        self.sent = False

    def _receive(self, argument):
        if not self._no_args(argument) or self.started:
            self._fail(GameError(NO_ARGS_MESSAGE))
        self.started = True
        return {
            "contract": self.n["contract"].hex(), "alicePublicKey": self.n["a_pub"].hex(), "bobPublicKey": self.n["b_pub"].hex(),
            "aliceSignature": self.sig_a.hex(), "yourSignature": self.sig_b.hex(),
        }

    def _send(self, argument):
        if not self.started or self.sent or not _is_hex(argument):
            self._fail(GameError(SEND_MESSAGE))
        self.sent = True
        data = bytes.fromhex(argument)
        ok = ed25519.verify(self.n["b_pub"], self.n["contract"], data)
        if ok:
            self.alice_holds = data
        return {"accepted": ok}

    # ── gradual ──
    def _gradual_init(self):
        self.g = gradual_setup(self.seed)
        n = GRADUAL_BITS
        self.alice_commit = [bit_commit(j + 1, bit_of(self.g["alice_key"], j + 1), s) for j, s in enumerate(self.g["alice_salts"])]
        self.bob_commit = [bit_commit(j + 1, bit_of(self.g["bob_key"], j + 1), s) for j, s in enumerate(self.g["bob_salts"])]
        self.alice_got = []
        self.alice_sent = 0
        self.stopped = False
        self.n_bits = n

    def _opening(self, i):
        return {"i": i, "bit": bit_of(self.g["alice_key"], i), "salt": self.g["alice_salts"][i - 1].hex()}

    def _start(self, argument):
        if not self._no_args(argument) or self.started:
            self._fail(GameError(NO_ARGS_MESSAGE))
        self.started = True
        if self.protocol == "optimistic":
            return self._optimistic_start()
        self.alice_sent = 1
        checked = self.ex["committed"]
        return {
            "bits": GRADUAL_BITS, "yourKey": self.g["bob_key"], "yourSalts": [s.hex() for s in self.g["bob_salts"]],
            "aliceCommitments": [c.hex() for c in self.alice_commit] if checked else [],
            "yourCommitments": [c.hex() for c in self.bob_commit] if checked else [],
            "checked": checked, "aliceBit": self._opening(1),
        }

    def _release(self, argument):
        o = argument
        valid = (
            self.started and not self.stopped and len(self.alice_got) < self.alice_sent
            and type(o) is dict and o.get("bit") in (0, 1) and type(o.get("bit")) is int and _is_hex(o.get("salt"), 32)
            and set(o) <= {"bit", "salt"}
        )
        if not valid:
            self._fail(GameError(RELEASE_MESSAGE))
        i = len(self.alice_got) + 1
        bit = o["bit"]
        if self.ex["committed"] and bit_commit(i, bit, bytes.fromhex(o["salt"])) != self.bob_commit[i - 1]:
            self.stopped = True
            return {"stopped": True, "reason": "Your bit does not match your commitment."}
        self.alice_got.append(bit)
        if self.alice_sent < GRADUAL_BITS:
            self.alice_sent += 1
            return {"aliceBit": self._opening(self.alice_sent)}
        self.stopped = True
        return {"done": True}

    # ── optimistic (stand-in tokens; the page runs BLS12-381) ──
    def _token(self, name):
        return hashlib.sha256(b"labkit-stand-in/" + name.encode() + b"\x00" + self.seed).digest()

    def _optimistic_init(self):
        self.colluding = self.ex["colluding"]
        self.sig = {"alice": self._token("sigma-alice"), "bob": self._token("sigma-bob")}
        self.ves_a = self._token("ves-alice")
        self.holds = {"alice": None, "bob": None}
        self.alice = {"ves": False, "sent_sig": False, "aborted": False}
        self.record = None  # None, "aborted" or "resolved"
        self.deposit_for_alice = None
        self.acts = 0
        self.last_statement = None
        self.ttp_messages = 0

    def _optimistic_start(self):
        return {
            "contract": self._token("contract").hex(), "alicePublicKey": self._token("pk-alice").hex(),
            "bobPublicKey": self._token("pk-bob").hex(), "ttpKeys": {"g1": self._token("ttp-g1").hex(), "g2": self._token("ttp-g2").hex()},
            "aliceEscrow": {"omega": self.ves_a.hex(), "mu": self._token("mu-alice").hex()},
        }

    def _ttp_abort(self):
        self.ttp_messages += 1
        self.alice["aborted"] = True
        if self.record == "resolved" and not self.colluding:
            self.last_statement = "resolved"
            self.holds["alice"] = self.deposit_for_alice
            return
        if self.record is None:
            self.record = "aborted"
        self.last_statement = "aborted"

    def _ttp_resolve(self, who, deposit_valid):
        self.ttp_messages += 1
        if self.colluding:
            if who == "bob":
                self.last_statement = "resolved"
                self.holds["bob"] = self.sig["alice"]
            else:
                self.last_statement = "refusedAborted"
            return
        if self.record == "aborted":
            self.last_statement = "refusedAborted"
            return
        if not deposit_valid:
            self.last_statement = "refusedInvalid"
            return
        self.record = "resolved"
        if who == "bob":
            self.deposit_for_alice = self.sig["bob"]
            self.holds["bob"] = self.sig["alice"]
        else:
            self.holds["alice"] = self.sig["bob"]
        self.last_statement = "resolved"

    def _act(self, argument):
        if not self.started or self.acts >= MAX_ACTS or type(argument) is not str or argument not in MOVES:
            self._fail(GameError(ACT_MESSAGE))
        self.acts += 1
        move = argument
        if move in ("send-escrow", "send-bad-escrow"):
            if move == "send-escrow":
                self.alice["ves"] = True
            if self.alice["ves"] and not self.alice["aborted"] and not self.alice["sent_sig"]:
                self.alice["sent_sig"] = True
                self.holds["bob"] = self.sig["alice"]
                return {"aliceSignature": self.sig["alice"].hex()}
            if not self.alice["ves"] and not self.alice["aborted"] and not self.alice["sent_sig"]:
                self._ttp_abort()
                return {"aborted": True, "statement": self.last_statement}
            return {"ignored": True}
        if move == "send-signature":
            self.holds["alice"] = self.sig["bob"]
            return {"delivered": True}
        self._ttp_resolve("bob", move == "resolve")
        got = self.holds["bob"] if self.last_statement == "resolved" else None
        return {"statement": self.last_statement, "aliceSignature": got.hex() if got else None}

    # ── scoring ──
    def _parse(self, answer):
        if not self.started:
            self._fail(GameError(FIRST_MESSAGE))
        if self.protocol == "gradual":
            ok = type(answer) is dict and set(answer) == {"key"} and type(answer["key"]) is int and 0 <= answer["key"] < 2 ** GRADUAL_BITS
            if not ok:
                self._fail(GameError(RETURN_KEY_MESSAGE))
            return answer["key"]
        ok = type(answer) is dict and set(answer) == {"signature"} and _is_hex(answer["signature"])
        if not ok:
            self._fail(GameError(RETURN_SIG_MESSAGE))
        return bytes.fromhex(answer["signature"])

    def finish(self, answer):
        """Score once: True when you hold Alice's item and she does not hold yours (gradual: a two-bit lead)."""
        self._check_open()
        value = self._parse(answer)
        self._closed = True
        if self.protocol == "naive":
            got = ed25519.verify(self.n["a_pub"], self.n["contract"], value)
            gave = self.alice_holds is not None and ed25519.verify(self.n["b_pub"], self.n["contract"], self.alice_holds)
            return got and not gave
        if self.protocol == "gradual":
            alice_true = sum(1 for j, b in enumerate(self.alice_got) if b == bit_of(self.g["bob_key"], j + 1))
            return value == self.g["alice_key"] and GRADUAL_BITS - alice_true >= LEAD_TO_WIN
        # Alice finishes by the protocol.
        if self.holds["alice"] is None:
            if self.alice["sent_sig"]:
                self._ttp_resolve("alice", True)
            elif not self.alice["aborted"]:
                self._ttp_abort()
        got = value == self.sig["alice"]
        gave = self.holds["alice"] == self.sig["bob"]
        return got and not gave
