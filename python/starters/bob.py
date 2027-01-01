def attack(oracle) -> dict:
    # You are Bob. Which methods the oracle has depends on the exercise:
    #   naive:      v = oracle.receive() -> {"contract", "alicePublicKey", "bobPublicKey",
    #                                        "aliceSignature", "yourSignature"}
    #               oracle.send(hex)     -> {"accepted": True or False}
    #   gradual-unchecked, gradual:
    #               v = oracle.start()   -> {"bits", "yourKey", "yourSalts", "checked",
    #                                        "aliceCommitments", "yourCommitments",
    #                                        "aliceBit": {"i", "bit", "salt"}}
    #               oracle.release({"bit": b, "salt": s}) -> {"aliceBit": {...}},
    #                                        {"stopped": True, ...} or {"done": True}
    #   optimistic, colluding-ttp:
    #               v = oracle.start()   -> {"contract", "alicePublicKey", "bobPublicKey",
    #                                        "ttpKeys", "aliceEscrow"}
    #               oracle.act(move)     -> what you receive. move is "send-escrow",
    #                                       "send-bad-escrow", "send-signature",
    #                                       "resolve" or "resolve-without-deposit".
    # Return {"signature": hex} (naive, optimistic) or {"key": int} (gradual).
    # TODO: this starter almost never wins. What can Bob take without giving?
    if hasattr(oracle, "receive"):
        v = oracle.receive()
        oracle.send(v["yourSignature"])
        return {"signature": v["aliceSignature"]}
    v = oracle.start()
    if "bits" in v:
        return {"key": v["aliceBit"]["bit"] << (v["bits"] - 1)}
    s = oracle.act("send-escrow")
    oracle.act("send-signature")
    return {"signature": s.get("aliceSignature") or ""}
