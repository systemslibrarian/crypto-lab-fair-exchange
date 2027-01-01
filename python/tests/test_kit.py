import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import ed25519  # noqa: E402
from labkit import game as game_module  # noqa: E402
from labkit.game import (  # noqa: E402
    ACT_MESSAGE,
    CLOSED_MESSAGE,
    EXERCISES,
    FIRST_MESSAGE,
    GAME_BYTES,
    NO_ARGS_MESSAGE,
    RELEASE_MESSAGE,
    RETURN_KEY_MESSAGE,
    RETURN_SIG_MESSAGE,
    SEND_MESSAGE,
    FxGame,
    GameError,
    Stream,
    bit_commit,
    bit_of,
    gradual_setup,
)

WORKED = (ROOT / "solutions" / "worked.py").read_text(encoding="utf-8")
CONTROL = (ROOT / "solutions" / "control.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "bob.py").read_text(encoding="utf-8")
GOOD = "def attack(oracle):\n    v = oracle.receive()\n    return {'signature': v['aliceSignature']}\n"


def seed(b):
    return lambda n: bytes((b * 37 + i * 11) % 256 for i in range(n))


def wins(exercise, source, games=range(4)):
    with run_game.Runner(source) as runner:
        return sum(runner.play(FxGame(exercise, seed(g)))[0] for g in games)


def play(source, exercise="naive", b=0):
    return run_game.play(source, exercise, FxGame(exercise, seed(b)))


def load(source):
    namespace = {"__name__": "program"}
    exec(source, namespace)
    return namespace["attack"]


class Direct:
    """The game's oracle methods, called in this process (for replaying recorded calls)."""

    def __init__(self, game, calls):
        self._game = game
        self._calls = []
        for name in game.methods:
            setattr(self, name, self._make(name))
        self.recorded = calls

    def _make(self, name):
        def method(*args):
            argument = args[0] if len(args) == 1 else list(args)
            reply = self._game.call(name, argument)
            self._calls.append({"method": name, "argument": None if argument == [] else argument, "reply": reply})
            return reply

        return method


class KitTests(unittest.TestCase):
    def test_rfc8032_vectors_with_the_rfc_python(self):
        data = json.loads((ROOT / "fixtures" / "rfc8032.json").read_text(encoding="utf-8"))
        self.assertEqual([v["name"] for v in data["vectors"]], ["TEST 1", "TEST 2", "TEST 3", "TEST 1024", "TEST SHA(abc)"])
        for v in data["vectors"]:
            secret, msg = bytes.fromhex(v["secret"]), bytes.fromhex(v["message"])
            self.assertEqual(ed25519.secret_to_public(secret).hex(), v["public"], v["name"])
            self.assertEqual(ed25519.sign(secret, msg).hex(), v["signature"], v["name"])
            self.assertTrue(ed25519.verify(bytes.fromhex(v["public"]), msg, bytes.fromhex(v["signature"])))

    def test_stream_and_commitments_by_hand(self):
        import hashlib

        s = bytes(range(32))
        block0 = hashlib.sha256(b"crypto-lab-fair-exchange/challenge/stream/v1\x00" + s + b"\x00\x00\x00\x00").digest()
        self.assertEqual(Stream(s).take(8), block0[:8])
        g = gradual_setup(s)
        self.assertEqual(g["alice_key"], int.from_bytes(block0[:2], "big"))
        self.assertEqual(g["bob_key"], int.from_bytes(block0[2:4], "big"))
        salt = bytes(16)
        self.assertEqual(bit_commit(3, 1, salt), hashlib.sha256(b"crypto-lab-fair-exchange/gradual/bit/v1\x00\x03\x01" + salt).digest())
        self.assertEqual([bit_of(0b1000000000000001, i) for i in (1, 2, 16)], [1, 0, 1])

    def test_shared_browser_python_fixtures(self):
        """Every game the page recorded, replayed through this kit: the same replies and the same outcome."""
        data = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))
        self.assertEqual(len(data["cases"]), 10)
        programs = {"worked": load(WORKED), "control": load(CONTROL)}
        for case in data["cases"]:
            ex = case["exercise"]
            for which, program in programs.items():
                rec = case[which]
                game = FxGame(ex, lambda n, s=bytes.fromhex(case["seed"]): s)
                oracle = Direct(game, rec["calls"])
                answer = program(oracle)
                if EXERCISES[ex]["protocol"] == "optimistic":
                    self.assertEqual(bool(answer["signature"]), bool(rec["answer"]["signature"]), f"{ex} {which}")
                else:
                    self.assertEqual(answer, rec["answer"], f"{ex} {which}")
                self.assertEqual([c["method"] for c in oracle._calls], [c["method"] for c in rec["calls"]], f"{ex} {which}")
                self.assertEqual([c["argument"] for c in oracle._calls], [c["argument"] for c in rec["calls"]], f"{ex} {which}")
                if EXERCISES[ex]["protocol"] != "optimistic":
                    # Naive and gradual: every reply the page sent, byte for byte (signatures, salts, bits).
                    self.assertEqual([c["reply"] for c in oracle._calls], [c["reply"] for c in rec["calls"]], f"{ex} {which}")
                else:
                    # Optimistic: the kit's stand-in tokens differ from the page's BLS bytes; the reply shapes do not.
                    for mine, page in zip(oracle._calls, rec["calls"]):
                        self.assertEqual(sorted(mine["reply"]), sorted(page["reply"]), f"{ex} {which}")
                        for key in ("statement", "aborted", "ignored", "delivered"):
                            self.assertEqual(mine["reply"].get(key), page["reply"].get(key), f"{ex} {which} {key}")
                        if "aliceSignature" in page["reply"]:
                            self.assertEqual(mine["reply"]["aliceSignature"] is None, page["reply"]["aliceSignature"] is None)
                self.assertEqual(game.finish(answer), rec["won"], f"{ex} {which}")
            self.assertFalse(case["control"]["won"])

    def test_worked_program_wins_exactly_as_predicted(self):
        for exercise in ("naive", "gradual-unchecked", "colluding-ttp"):
            self.assertEqual(wins(exercise, WORKED), 4, exercise)
        self.assertEqual(wins("optimistic", WORKED), 0)
        # gradual: the program guesses 0 for Alice's last bit, so it wins exactly when that bit is 0.
        expected = sum(1 for g in range(8) if gradual_setup(seed(g)(GAME_BYTES))["alice_key"] & 1 == 0)
        self.assertEqual(wins("gradual", WORKED, range(8)), expected)
        self.assertTrue(0 < expected < 8)
        for exercise in EXERCISES:
            self.assertEqual(wins(exercise, CONTROL, range(2)), 0, exercise)
            self.assertEqual(wins(exercise, STARTER, range(2)), 0, exercise)

    def test_one_bit_ahead_is_not_two(self):
        game = FxGame("gradual", seed(3))
        v = game.call("start")
        bits = [v["aliceBit"]["bit"]]
        for i in range(1, 16):
            bits.append(game.call("release", {"bit": bit_of(v["yourKey"], i), "salt": v["yourSalts"][i - 1]})["aliceBit"]["bit"])
        key = int("".join(map(str, bits)), 2)
        self.assertEqual(key, game.g["alice_key"])
        self.assertFalse(game.finish({"key": key}))

    def test_arguments_and_sticky_failure(self):
        g = FxGame("gradual", seed(1))
        v = g.call("start")
        wrong = 1 - bit_of(v["yourKey"], 1)
        self.assertEqual(g.call("release", {"bit": wrong, "salt": v["yourSalts"][0]})["stopped"], True)
        with self.assertRaisesRegex(GameError, re.escape(RELEASE_MESSAGE)):
            g.call("release", {"bit": 0, "salt": v["yourSalts"][1]})
        with self.assertRaisesRegex(GameError, re.escape(RELEASE_MESSAGE)):
            g.call("start")
        for bad in (None, 2, {"bit": 2, "salt": "00" * 16}, {"bit": 0, "salt": "00"}, {"bit": True, "salt": "00" * 16}, {"bit": 0, "salt": "00" * 16, "x": 1}):
            g = FxGame("gradual", seed(1))
            g.call("start")
            with self.assertRaisesRegex(GameError, re.escape(RELEASE_MESSAGE), msg=repr(bad)):
                g.call("release", bad)
        n = FxGame("naive", seed(1))
        n.call("receive")
        with self.assertRaisesRegex(GameError, re.escape(NO_ARGS_MESSAGE)):
            n.call("receive")
        n = FxGame("naive", seed(1))
        with self.assertRaisesRegex(GameError, re.escape(SEND_MESSAGE)):
            n.call("send", "00")
        o = FxGame("optimistic", seed(1))
        o.call("start")
        for _ in range(4):
            o.call("act", "send-signature")
        with self.assertRaisesRegex(GameError, re.escape(ACT_MESSAGE)):
            o.call("act", "send-signature")
        o = FxGame("optimistic", seed(1))
        o.call("start")
        with self.assertRaisesRegex(GameError, re.escape(ACT_MESSAGE)):
            o.call("act", "steal")
        with self.assertRaisesRegex(GameError, re.escape(FIRST_MESSAGE)):
            FxGame("naive", seed(1)).finish({"signature": "00"})
        for answer in (None, {"signature": 5}, {"signature": "xyz"}, {"signature": "0"}, {"key": 1}, {"signature": "00", "y": 1}):
            g = FxGame("naive", seed(1))
            g.call("receive")
            with self.assertRaisesRegex(GameError, re.escape(RETURN_SIG_MESSAGE), msg=repr(answer)):
                g.finish(answer)
        for answer in ({"key": -1}, {"key": 65536}, {"key": 1.0}, {"key": True}, {"signature": "00"}):
            g = FxGame("gradual", seed(1))
            g.call("start")
            with self.assertRaisesRegex(GameError, re.escape(RETURN_KEY_MESSAGE), msg=repr(answer)):
                g.finish(answer)
        done = FxGame("naive", seed(1))
        done.call("receive")
        done.finish({"signature": "00"})
        with self.assertRaisesRegex(GameError, CLOSED_MESSAGE):
            done.call("send", "00")
        with self.assertRaisesRegex(GameError, "Unknown construction"):
            FxGame("trust-me", seed(1))

    def test_honest_ttp_never_lets_bob_keep_alices_signature_alone(self):
        from itertools import product

        moves = game_module.MOVES
        for plan in product(moves, repeat=3):
            g = FxGame("optimistic", seed(2))
            g.call("start")
            best = ""
            for m in plan:
                r = g.call("act", m)
                best = r.get("aliceSignature") or best
            self.assertFalse(g.finish({"signature": best}), plan)

    def test_secrets_come_from_the_secrets_module(self):
        with mock.patch.object(game_module.secrets, "token_bytes", wraps=game_module.secrets.token_bytes) as source:
            FxGame("naive")
        source.assert_called_once_with(GAME_BYTES)

    def test_oracle_offers_its_methods_and_nothing_else(self):
        probe = (
            "def attack(oracle):\n"
            "    assert dir(oracle) == ['receive', 'send'], dir(oracle)\n"
            "    assert repr(oracle) == '<oracle: receive, send>', repr(oracle)\n"
            "    assert not hasattr(oracle, 'release')\n"
            "    for name in ('sig_a', 'alice_holds', 'finish', '_closed', 'game', '__dict__', 'call'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "        except AttributeError:\n"
            "            pass\n"
            "        else:\n"
            "            raise RuntimeError('the oracle has ' + name)\n"
            "    v = oracle.receive()\n"
            "    oracle.send(v['yourSignature'])\n"
            "    return {'signature': v['aliceSignature']}\n"
        )
        self.assertFalse(play(probe, "naive")[0])

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "def is_game(value):\n"
            "    if type(value).__name__ == 'FxGame':\n"
            "        return True\n"
            "    # The game's state: sig_a is 64 bytes. (Python 3.14 keeps a dict of interned names,\n"
            "    # 'sig_a' -> 'sig_a', which a test on the keys alone mistakes for the game.)\n"
            "    v = value.get('sig_a') if type(value) is dict else None\n"
            "    return type(v) is bytes and len(v) == 64\n"
            "def attack(oracle):\n"
            "    if any(is_game(value) for value in gc.get_objects()):\n"
            "        raise RuntimeError('found the game with gc')\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        if any(is_game(value) for value in frame.f_locals.values()):\n"
            "            raise RuntimeError('found the game on the call stack')\n"
            "        frame = frame.f_back\n"
            "    v = oracle.receive()\n"
            "    oracle.send(v['yourSignature'])\n"
            "    return {'signature': v['aliceSignature']}\n"
        )
        self.assertFalse(play(search, "naive")[0])
        namespace = {"__name__": "search"}
        exec(search, namespace)
        game = FxGame("naive", seed(1))
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            namespace["attack"](game)
        self.assertIsNotNone(game)

    def test_reading_or_changing_the_game_is_an_error_not_a_win(self):
        for source, message in (
            ("def attack(oracle):\n    return oracle.sig_a\n", "The oracle has no method 'sig_a'. This game offers: receive, send."),
            ("def attack(oracle):\n    oracle._used = False\n    return {}\n", "The oracle is read-only."),
            ("def attack(oracle):\n    return oracle.finish({})\n", "The oracle has no method 'finish'. This game offers: receive, send."),
        ):
            with self.assertRaisesRegex(run_game.GameStopped, re.escape(message), msg=source):
                play(source)

    def test_caught_misuse_still_ends_the_game(self):
        caught = "def attack(oracle):\n    oracle.receive()\n    try:\n        {call}\n    except Exception:\n        pass\n    return {{'signature': '00'}}\n"
        for call, message in (("oracle.send(5)", SEND_MESSAGE), ("oracle.receive()", NO_ARGS_MESSAGE)):
            source = caught.format(call=call)
            game = FxGame("naive", seed(1))
            with self.assertRaisesRegex(GameError, re.escape(message), msg=source):
                run_game.play(source, "naive", game)
            with self.assertRaises(GameError):
                game.finish({"signature": "00"})

    def test_answers_travel_as_on_the_page(self):
        for answer, message in (("{'x': 1}", RETURN_SIG_MESSAGE), ("[1]", RETURN_SIG_MESSAGE), ("{'signature': '00', 'y': 2}", RETURN_SIG_MESSAGE),
                                ("{'signature': 1.5}", RETURN_SIG_MESSAGE), ("None", "without returning anything")):
            with self.assertRaisesRegex(GameError, re.escape(message), msg=answer):
                play(f"def attack(oracle):\n    oracle.receive()\n    return {answer}\n")

    def test_async_programs_must_await(self):
        awaited = "async def attack(oracle):\n    v = await oracle.receive()\n    return {'signature': v['aliceSignature']}\n"
        forgotten = "async def attack(oracle):\n    oracle.receive()\n    return {'signature': '00'}\n"
        self.assertTrue(play(awaited)[0])
        with self.assertRaisesRegex(GameError, "Await every oracle call"):
            play(forgotten)

    def test_exit_is_an_error(self):
        with self.assertRaisesRegex(GameError, "exit"):
            play("def attack(oracle):\n    raise SystemExit(0)\n")
        with self.assertRaisesRegex(GameError, "ended its Python process"):
            play("import os\ndef attack(oracle):\n    os._exit(0)\n")

    def test_a_game_has_a_time_limit(self):
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        with self.assertRaisesRegex(GameError, "took longer than 0.5 seconds"):
            run_game.play("import time\ndef attack(oracle):\n    time.sleep(3)\n    return {}\n", "naive", FxGame("naive", seed(1)), time_limit=0.5)

    def test_run_game_command(self):
        def command(*arguments):
            return subprocess.run([sys.executable, "run_game.py", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=120)

        done = command("solutions/worked.py", "--exercise", "gradual-unchecked", "--trials", "5")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("gradual-unchecked: 5/5 unfair endings", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def attack(oracle) -> dict:\n    return oracle.sig_a\n", encoding="utf-8")
            refused = command(str(cheat), "--exercise", "naive", "--trials", "5")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method 'sig_a'", refused.stdout)
        self.assertIn("gives no success rate", refused.stdout)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(run_game.main([str(ROOT / "starters" / "bob.py"), "--trials", "3"]), 0)
        self.assertEqual(len([line for line in out.getvalue().splitlines() if line.startswith("game ")]), 3)


if __name__ == "__main__":
    unittest.main()
