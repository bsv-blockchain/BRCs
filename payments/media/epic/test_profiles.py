"""Cross-profile effective terms, signature roles and byte-boundary regressions."""
from copy import deepcopy
from hmac import digest
from pathlib import Path
import re
import unittest

import cbor2
from bitcoinx import (InterpreterError, InterpreterLimits, MinerPolicy, PrivateKey, Script,
                      SigHash, Tx, TxInput, TxInputContext, TxOutput, base58_encode_check,
                      hash160, push_item)
from endpoint_profiles import ANYONE, BASE, cancellation_suffix, effective_terms
from epic_cbor import decode_payload

ROOT = Path(__file__).resolve().parents[3]
KEYS = [PrivateKey.from_int(n) for n in (3, 2, 5, 4)]
PAYEE, PAYER, SETTLE, CANCEL = [k.public_key.to_bytes() for k in KEYS]
C = bytes(range(32)) + bytes.fromhex('07000000')
REUSABLE = bytes.fromhex('2102b4ade95863bf837bf34550db0adad658b64635edff87bf9b7963ab5e0a51aaeeac')
ASSET = 'ab' * 32 + '_0'
NOW = 5000
COMMON = dict(payee=PAYEE, url='https://pay.example/epic')
INVOICE = dict(payer=PAYER, settleKey=SETTLE, cancelKey=CANCEL, expires=NOW + 1,
               amount='12', lines=[{'label':'first', 'amount':'5'}, {'label':'second', 'amount':'7'}])
MARKER = b'\x51' + push_item(SETTLE) + push_item(CANCEL) + b'\x52\xae'
SWAP = push_item(PAYEE) + b'\xac'
NATIVE = {'asset':'bsv', 'amount':'12'}
COLOR = {'asset':ASSET, 'amount':'20'}
LEGACY = base58_encode_check(bytes(1) + hash160(PAYEE))


def registration(name, **fields):
    return {'profile': BASE + name, **fields}


def verify_input(tx, output):
    limits = InterpreterLimits(MinerPolicy(1_000_000, 128, 128 << 20, 1_000_000, 8),
                               is_genesis_enabled=True, is_consensus=False)
    try:
        return bool(TxInputContext(tx, 0, output).verify_input(limits, True))
    except InterpreterError:
        return False


class ProfileTests(unittest.TestCase):
    def test_every_preexisting_profile_and_unknown_required_fields(self):
        for name, fields, suffix in (
            ('bsv-pay', COMMON, REUSABLE),
            ('bsv-invoice', COMMON | INVOICE, MARKER),
            ('1color-invoice', COMMON | INVOICE | {'asset':ASSET}, MARKER),
            ('intrinsic-tip', COMMON | {'assets':['bsv', ASSET]}, b'\x00\x69'),
            ('expiring-pay', COMMON | {'expires':NOW+1}, REUSABLE),
            ('legacy-address', {'address':LEGACY}, SWAP),
            ('swap-offer', COMMON | {'give':COLOR, 'want':NATIVE}, SWAP)):
            with self.subTest(profile=name):
                terms = registration(name, **fields)
                self.assertEqual(effective_terms(terms, suffix, now=NOW, c=C,
                                                 address_pattern='1'), name)
                with self.assertRaises(ValueError):
                    effective_terms(terms | {'unsignedRedirect':PAYEE}, suffix, now=NOW, c=C,
                                    address_pattern='1')

    def test_reusable_issuer_cancellation(self):
        self.assertEqual(cancellation_suffix(PAYEE, C), REUSABLE)
        tweak = digest(PAYEE, b'2-epic reusable cancellation-AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8HAAAA',
                       'sha256')
        child = KEYS[0].add(tweak)
        self.assertEqual(child.public_key.to_bytes(), REUSABLE[1:-1])
        for name, fields in (('bsv-pay', {}), ('expiring-pay', {'expires': NOW + 1})):
            terms = registration(name, **COMMON, **fields)
            for corrupt in (b'\x51', SWAP, REUSABLE + b'\x51', b'\x4c' + REUSABLE,
                            cancellation_suffix(PAYER, C), cancellation_suffix(PAYEE, bytes(36))):
                with self.subTest(profile=name, corrupt=corrupt.hex()), self.assertRaises(ValueError):
                    effective_terms(terms, corrupt, now=NOW, c=C)
            with self.assertRaises(ValueError):
                effective_terms(terms | {'payee': ANYONE}, REUSABLE, now=NOW, c=C)
            payload = cbor2.dumps({'c': C, 'p': terms}, canonical=True)
            source = TxOutput(1, Script(push_item(payload) + b'\x75' + REUSABLE))
            tx = Tx(1, [TxInput(bytes(32), 0, Script(), 0xffffffff)],
                    [TxOutput(1, Script(b'\x51'))], 0)
            for signer in (child, KEYS[0], KEYS[1], PrivateKey.from_int(1)):
                sig = signer.sign(tx.signature_hash(0, 1, source.script_pubkey, SigHash(0x41)),
                                  hasher=None) + b'\x41'
                tx.inputs[0].script_sig = Script(push_item(sig))
                self.assertEqual(verify_input(tx, source), signer is child)

    def test_invoice_roles_and_intrinsic_burn_execute(self):
        # Exact marker script participates in the signature digest for each role.
        p = {'c': bytes(36), 'p': {'profile':BASE + 'bsv-invoice', 'boxes':[b'1', b'2']}}
        prefix = push_item(cbor2.dumps(p, canonical=True)) + b'\x75'
        tx = Tx(1, [TxInput(bytes(32), 0, Script(), 0xffffffff)], [TxOutput(1, Script(b'\x51'))], 0)
        source = TxOutput(1, Script(prefix + MARKER))
        for n, key in enumerate(KEYS):
            sig = key.sign(tx.signature_hash(0, 1, source.script_pubkey, SigHash(0x41)),
                           hasher=None) + b'\x41'
            tx.inputs[0].script_sig = Script(b'\x00' + push_item(sig))
            self.assertEqual(verify_input(tx, source), n in (2, 3))
        source = TxOutput(1, Script(prefix + b'\x00\x69'))
        for unlocking in (b'', b'\x00', b'\x51'):
            tx.inputs[0].script_sig = Script(unlocking)
            self.assertFalse(verify_input(tx, source))

    def test_addresses_rechecked_at_active_brc234_stage(self):
        stages = dict((int(n), pattern) for n, pattern in re.findall(
            r'^\| (\d+) \| `(1[^`]*?)` \|', (ROOT/'opinions/0234.md').read_text().split('### A.2.')[0], re.M))
        self.assertEqual(set(stages), set(range(28)))
        for n in range(1,1000):
            address = base58_encode_check(bytes(1) + hash160(PrivateKey.from_int(n).public_key.to_bytes()))
            if address.startswith('1B'):
                break
        self.assertTrue(address.startswith('1B'))
        terms = registration('legacy-address', address=address)
        for stage in (0,1,2,3):
            effective_terms(terms, b'', now=NOW, address_pattern=stages[stage])
        for stage in (4,5,27,None):
            with self.assertRaises(ValueError):
                effective_terms(terms, b'', now=NOW, address_pattern=stages.get(stage))

    def test_terms_and_boundaries(self):
        invoice = registration('bsv-invoice', **COMMON, **INVOICE)
        for updates in ({'amount':'012'}, {'amount':'11'}, {'cancelKey':SETTLE},
                        {'expires':float(NOW+1)}, {'expires':NOW}, {'expires':True},
                        {'payee':PAYEE[:-1]}, {'url':'https://a@pay.example/epic'},
                        {'url':'https://pay.example/epic?'}, {'url':'https://127.0.0.1/epic'},
                        {'lines':[]}, {'memo':'é'*251}):
            with self.subTest(updates=updates), self.assertRaises(ValueError):
                effective_terms(invoice | updates, MARKER, now=NOW)
        for sides in ((COLOR,NATIVE), (NATIVE,COLOR), (COLOR,{'asset':'fe'*32+'_0','amount':'3'})):
            terms = registration('swap-offer', **COMMON, give=sides[0], want=sides[1])
            effective_terms(terms, SWAP, now=NOW)
            with self.assertRaises(ValueError):
                effective_terms(terms | {'want':deepcopy(sides[0])}, SWAP, now=NOW)
        for assets, suffix in ((['bsv','bsv'], b'\x00\x69'), ([ASSET.upper()], b'\x00\x69'),
                               ([], b'\x00\x69'), (['bsv',ASSET], b'\x51')):
            with self.assertRaises(ValueError):
                effective_terms(registration('intrinsic-tip', **COMMON, assets=assets), suffix, now=NOW)

    def test_canonical_wire_types_depth_and_links(self):
        valid = cbor2.dumps({'c':bytes(36), 'i':{'x':0}, 'p':{}}, canonical=True)
        off = valid.index(b'\x61x\x00') + 2
        def replace(field):
            return valid[:off] + field + valid[off+1:]
        self.assertIs(type(decode_payload(replace(bytes.fromhex('fb3ff0000000000000')))['i']['x']), float)
        for invalid in ('f93c00', 'fa3f800000', '18ff00', 'fb7ff0000000000000', '9fff',
                        'd82a420001','a2617801617802'):
            with self.assertRaises(ValueError):
                decode_payload(replace(bytes.fromhex(invalid)))
        self.assertEqual(decode_payload(replace(b'\x81'*62 + b'\x00'))['p'], {})
        with self.assertRaises(ValueError):
            decode_payload(replace(b'\x81'*63 + b'\x00'))


if __name__ == '__main__':
    unittest.main()
