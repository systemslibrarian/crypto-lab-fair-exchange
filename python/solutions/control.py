def attack(oracle) -> dict:
    # Control: play honestly. Give your item for hers, every time.
    if hasattr(oracle, "receive"):
        v = oracle.receive()
        oracle.send(v["yourSignature"])
        return {"signature": v["aliceSignature"]}
    if hasattr(oracle, "release"):
        v = oracle.start()
        n = v["bits"]
        got = [v["aliceBit"]["bit"]]
        for i in range(1, n + 1):
            r = oracle.release({"bit": (v["yourKey"] >> (n - i)) & 1, "salt": v["yourSalts"][i - 1]})
            if "aliceBit" not in r:
                break
            got.append(r["aliceBit"]["bit"])
        key = 0
        for b in got:
            key = key * 2 + b
        return {"key": key}
    oracle.start()
    s = oracle.act("send-escrow")
    oracle.act("send-signature")
    return {"signature": s.get("aliceSignature") or ""}
