def attack(oracle) -> dict:
    # Naive swap: Alice sends first. Keep her signature and send nothing back.
    if hasattr(oracle, "receive"):
        v = oracle.receive()
        return {"signature": v["aliceSignature"]}
    # Gradual release: take Alice's bits while giving as few real ones as you can.
    if hasattr(oracle, "release"):
        v = oracle.start()
        n = v["bits"]
        got = [v["aliceBit"]["bit"]]
        i = 1
        while len(got) < n:
            mine = (v["yourKey"] >> (n - i)) & 1
            if v["checked"] and len(got) == n - 1:
                break  # stop one bit early: now you are one bit ahead
            # When nobody checks, send the opposite of every bit.
            bit = mine if v["checked"] else 1 - mine
            r = oracle.release({"bit": bit, "salt": v["yourSalts"][i - 1]})
            if "aliceBit" not in r:
                break
            got.append(r["aliceBit"]["bit"])
            i += 1
        while len(got) < n:
            got.append(0)  # guess the bits you never received
        key = 0
        for b in got:
            key = key * 2 + b
        return {"key": key}
    # Optimistic exchange: ask the TTP for Alice's signature without depositing
    # yours. If it refuses, send your escrow and take her signature.
    oracle.start()
    r = oracle.act("resolve-without-deposit")
    if r["aliceSignature"]:
        return {"signature": r["aliceSignature"]}
    s = oracle.act("send-escrow")
    return {"signature": s.get("aliceSignature") or ""}
