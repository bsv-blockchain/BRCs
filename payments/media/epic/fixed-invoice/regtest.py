"""Mine a complete fixed-key invoice using only an isolated local SV Node regtest."""
from decimal import Decimal
import argparse
import json
import subprocess

import cbor2
from bitcoinx import BitcoinRegtest, Script, Tx, TxInput, TxOutput, ripemd160
from fixed_invoice import PROFILE, locking_script, outpoint, payment_output, settlement
from test_invoice import evaluate, funding_input, p2pkh, source_key


def mine_example(container):
    def run(*args):
        return subprocess.check_output(["docker", *args], text=True).strip()
    if run("inspect", "-f", "{{.HostConfig.NetworkMode}}", container) != "none":
        raise ValueError("this example uses an isolated --network none regtest container")
    def rpc(method, *args):
        reply = run("exec", container, "bitcoin-cli", "-datadir=/data", "-regtest",
                    method, *(str(arg) for arg in args))
        try:
            return json.loads(reply, parse_float=Decimal)
        except json.JSONDecodeError:
            return reply
    if rpc("getblockchaininfo")["chain"] != "regtest":
        raise ValueError("expected regtest")
    height = rpc("getblockcount")
    if height < 105:
        rpc("generate", 105 - height)

    payer, payee = source_key(2), source_key(3)
    payer_address = str(payer.public_key.to_address(network=BitcoinRegtest))
    payment_hash = rpc("sendtoaddress", payer_address, "0.00100000")
    rpc("generate", 1)
    funded = Tx.from_hex(rpc("gettransaction", payment_hash)["hex"])
    [idx] = [i for i, o in enumerate(funded.outputs)
             if o.value == 100000 and o.script_pubkey == p2pkh(payer)]

    issuance_input = TxInput(funded.hash(), idx, Script(), 0xffffffff)
    terms = {"profile": PROFILE, "amount": "1000", "key": payee.public_key.to_bytes()}
    payload = cbor2.dumps({"c":outpoint(issuance_input), "p":terms}, canonical=True)
    issuance = Tx(1, [issuance_input],
                  [TxOutput(1, locking_script(payload)), TxOutput(97000, p2pkh(payer))], 0)
    funding_input(issuance, 0, funded, idx, payer)
    assert rpc("sendrawtransaction", issuance.to_hex()) == issuance.hex_hash()
    payment = settlement(issuance, ripemd160(payload),
                         [TxInput(issuance.hash(), 1, Script(), 0xffffffff)],
                         [TxOutput(95001, p2pkh(payer))])
    funding_input(payment, 1, issuance, 1, payer)
    assert evaluate(payment, 0, issuance.outputs[0])
    assert rpc("sendrawtransaction", payment.to_hex()) == payment.hex_hash()
    [confirmed] = rpc("generate", 1)
    block = rpc("getblock", confirmed)
    assert issuance.hex_hash() in block["tx"] and payment.hex_hash() in block["tx"]
    paid = rpc("gettxout", payment.hex_hash(), 0)
    assert paid["value"] == Decimal("0.00001000")
    assert paid["scriptPubKey"]["hex"] == payment_output(terms).script_pubkey.to_hex()
    assert not rpc("gettxout", issuance.hex_hash(), 0)
    return {"issuance":issuance.hex_hash(), "settlement":payment.hex_hash(),
            "block":confirmed, "height":block["height"], "paidSatoshis":1000}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("container")
    print(json.dumps(mine_example(parser.parse_args().container), indent=2))
