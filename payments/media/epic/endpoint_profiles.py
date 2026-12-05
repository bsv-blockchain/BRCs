"""Reference term and marker checks for EPIC §§5.1–5.7, after common decoding.
The caller verifies introductions, certificate decisions, signatures, token proofs,
DNS/peer authentication and active chain state as required by the selected profile.
"""
from base64 import b64encode
from hmac import digest
import ipaddress
import re
from urllib.parse import urlsplit

from bitcoinx import PublicKey, base58_decode_check, base58_encode_check, push_item

BASE = 'https://brc.dev/epic/v1/'
NATIVE_MAX = 2_100_000_000_000_000
COLOR_MAX = (1 << 64) - 1
CURVE_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
ANYONE = bytes.fromhex('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
ADDRESSED = {'bsv-invoice', '1color-invoice'}
REUSABLE_ENDPOINT = {'bsv-pay', 'expiring-pay'}
FIELDS = {
    'bsv-pay': set(),
    'bsv-invoice': {'payer', 'amount', 'expires', 'settleKey', 'cancelKey'},
    '1color-invoice': {'payer', 'amount', 'expires', 'settleKey', 'cancelKey', 'asset'},
    'intrinsic-tip': {'assets'},
    'expiring-pay': {'expires'},
    'legacy-address': {'address'},
    'swap-offer': {'give', 'want'},
}


def insist(condition, reason):
    if not condition:
        raise ValueError(reason)


def point(key):
    insist(isinstance(key, bytes) and len(key) == 33 and key[0] in (2, 3), 'public key')
    PublicKey.from_bytes(key)
    return key


def cancellation_suffix(payee, c):
    """Derive the payee's public child using BRC-43's publicly known scalar 1."""
    point(payee)
    insist(payee != ANYONE and isinstance(c, bytes) and len(c) == 36, 'cancellation terms')
    invoice = b'2-epic reusable cancellation-' + b64encode(c)
    # ECDH(payee, 1) is payee itself; BRC-42 uses its compressed encoding.
    tweak = int.from_bytes(digest(payee, invoice, 'sha256'), 'big') % CURVE_ORDER
    key = PublicKey.from_bytes(payee).add(tweak.to_bytes(32, 'big')).to_bytes()
    return push_item(key) + b'\xac'


def decimal(value, maximum):
    insist(isinstance(value, str) and re.fullmatch('[1-9][0-9]{0,19}', value)
           and int(value) <= maximum, 'amount')
    return int(value)


def asset_limit(asset):
    if asset == 'bsv':
        return NATIVE_MAX
    insist(isinstance(asset, str) and re.fullmatch('[0-9a-f]{64}_0', asset), 'asset')
    return COLOR_MAX


def endpoint(value):
    insist(isinstance(value, str) and all(ord(c) > 32 for c in value), 'URL')
    u = urlsplit(value)
    insist(u.scheme == 'https' and u.hostname and u.username is None
           and '?' not in value and '#' not in value and '\\' not in value, 'HTTPS endpoint')
    u.port  # Force validation of a supplied port.
    try:
        ipaddress.ip_address(u.hostname)
    except ValueError:
        hostname = u.hostname.encode('idna').decode('ascii').rstrip('.')
        labels = hostname.split('.')
        insist(len(hostname) <= 253 and all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?',
                                                       label) for label in labels), 'DNS hostname')
        return
    raise ValueError('expected DNS hostname')


def effective_terms(terms, suffix, *, now, c=None, address_pattern=None):
    """Validate plaintext terms and the profile suffix at a signing decision.
    For Legacy Address, supply the exact BRC-234 address pattern at the verified
    active stage. Lack of an applicable, independently established stage fails.
    """
    uri = terms['profile']
    insist(isinstance(uri, str) and uri.startswith(BASE), 'unknown profile')
    name = uri[len(BASE):]
    insist(name in FIELDS, 'unknown profile')
    required = FIELDS[name] | {'profile'}
    optional = set()
    if name != 'legacy-address':
        required |= {'url', 'payee'}
        optional.add('facilitator')
    if name in ADDRESSED:
        optional |= {'lines', 'memo'}
    insist(required <= terms.keys() <= required | optional, 'profile fields')
    if name == 'legacy-address':
        address = terms['address']
        data = base58_decode_check(address)
        insist(len(data) == 21 and data[0] == 0 and base58_encode_check(data) == address,
               'expected canonical BRC-234 P2PKH address')
        insist(address_pattern and re.match(address_pattern, address), 'address stage')
        return name
    point(terms['payee'])
    endpoint(terms['url'])
    if 'facilitator' in terms:
        route = terms['facilitator']
        insist(isinstance(route, dict) and set(route) == {'key', 'sig'} and
               point(route['key']) != terms['payee'] and isinstance(route['sig'], bytes)
               and 8 <= len(route['sig']) <= 72, 'delegation fields')
    if 'expires' in terms:
        deadline = terms['expires']
        insist(type(deadline) is int and 0 < deadline < (1 << 53) and now < deadline, 'expiry')
    if name in REUSABLE_ENDPOINT:
        insist(suffix == cancellation_suffix(terms['payee'], c), 'reusable cancellation lock')
    if name in ADDRESSED:
        settle, cancel = point(terms['settleKey']), point(terms['cancelKey'])
        point(terms['payer'])
        insist(settle != cancel and suffix == b'\x51' + push_item(settle) + push_item(cancel)
               + b'\x52\xae', 'addressed invoice lock')
        asset = terms.get('asset', 'bsv')
        insist(name != '1color-invoice' or asset != 'bsv', 'expected color')
        limit = asset_limit(asset)
        total = decimal(terms['amount'], limit)
        if 'lines' in terms:
            lines = terms['lines']
            insist(isinstance(lines, list) and 1 <= len(lines) <= 256, 'invoice lines')
            parts = []
            for line in lines:
                insist(isinstance(line, dict) and set(line) == {'amount', 'label'} and
                       isinstance(line['label'], str) and 1 <= len(line['label'].encode()) <= 120,
                       'invoice line')
                parts.append(decimal(line['amount'], limit))
            insist(sum(parts) == total, 'invoice total')
        if 'memo' in terms:
            insist(isinstance(terms['memo'], str) and len(terms['memo'].encode()) <= 500, 'memo')
    if name == 'intrinsic-tip':
        assets = terms['assets']
        insist(isinstance(assets, list) and assets and all(isinstance(a, str) for a in assets)
               and len(set(assets)) == len(assets) and suffix == b'\x00\x69', 'intrinsic tip')
        for asset in assets:
            asset_limit(asset)
    if name == 'swap-offer':
        for leg in (terms['give'], terms['want']):
            insist(isinstance(leg, dict) and set(leg) == {'asset', 'amount'}, 'swap leg')
            decimal(leg['amount'], asset_limit(leg['asset']))
        insist(terms['give']['asset'] != terms['want']['asset'] and
               suffix == push_item(terms['payee']) + b'\xac', 'swap assets or marker')
    return name
