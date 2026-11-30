import re
from typing import Dict, List, Optional, Tuple
from .load import InputError
from .typed import ATOMS, number

U = 'uint256'
DETAILS = {'token': 'address', 'amount': 'uint160', 'expiration': 'uint48', 'nonce': 'uint48'}
TOKEN = {'token': 'address', 'amount': U}
TRANSFER = {'permitted': 'TokenPermissions', 'spender': 'address', 'nonce': U, 'deadline': U}
AUTH = {'from': 'address', 'to': 'address', 'value': U, 'validAfter': U, 'validBefore': U, 'nonce': 'bytes32'}
LAYOUTS = {
    'Permit': {'owner': 'address', 'spender': 'address', 'value': U, 'nonce': U, 'deadline': U},
    'PermitSingle': {'details': 'PermitDetails', 'spender': 'address', 'sigDeadline': U},
    'PermitBatch': {'details': 'PermitDetails[]', 'spender': 'address', 'sigDeadline': U},
    'PermitTransferFrom': TRANSFER,
    'PermitBatchTransferFrom': dict(TRANSFER, permitted='TokenPermissions[]'),
    'PermitWitnessTransferFrom': dict(TRANSFER, witness=''),
    'PermitBatchWitnessTransferFrom': dict(TRANSFER, permitted='TokenPermissions[]', witness=''),
    'TransferWithAuthorization': AUTH,
    'ReceiveWithAuthorization': AUTH,
}


def _layout(types: dict, name: str, expected: Dict[str, str], witness: bool = False) -> bool:
    members = types.get(name)
    if not isinstance(members, list):
        return False
    if len({m['name'] for m in members}) != len(members):
        return False
    actual = {(m['name'], m['type']) for m in members}
    if witness:
        witness_types = {member_type for member_name, member_type in actual if member_name == 'witness'}
        if len(witness_types) != 1:
            return False
        witness_type = next(iter(witness_types))
        if witness_type not in types or witness_type in ATOMS:
            return False
        actual.remove(('witness', witness_type))
        actual.add(('witness', ''))
    return actual == set(expected.items())


def grant_report(doc: dict, now: Optional[int], max_window: int) -> Tuple[List[str], List[Tuple[str, str]]]:
    kind = doc['primaryType']
    if kind not in LAYOUTS:
        return [], []
    types, msg = doc['types'], doc['message']
    witness = kind in ('PermitWitnessTransferFrom', 'PermitBatchWitnessTransferFrom')
    valid = _layout(types, kind, LAYOUTS[kind], witness)
    if kind in ('PermitSingle', 'PermitBatch'):
        valid = valid and _layout(types, 'PermitDetails', DETAILS)
    if 'TransferFrom' in kind:
        valid = valid and _layout(types, 'TokenPermissions', TOKEN)
    if not valid:
        return [], [('grant-unrecognized', kind + ' does not have the members of the known layout')]
    if kind in ('PermitSingle', 'PermitBatch'):
        entries = [msg['details']] if kind == 'PermitSingle' else msg['details']
    elif 'TransferFrom' in kind:
        entries = [msg['permitted']] if kind in ('PermitTransferFrom', 'PermitWitnessTransferFrom') else msg['permitted']
    else:
        entries = [msg]
    if witness:
        if not entries:
            return [], [('grant-unrecognized', kind + ' carries an app-defined witness; no permitted tokens')]
        return [], [('grant-unrecognized', kind + ' carries an app-defined witness; permitted token ' + entry['token'] + ' amount ' + str(number(entry['amount']))) for entry in entries]
    if entries and now is None:
        raise InputError('--now is required for a request with a time limit')
    lines: List[str] = []
    findings: List[Tuple[str, str]] = []
    for index, entry in enumerate(entries, 1):
        is_auth = kind in ('TransferWithAuthorization', 'ReceiveWithAuthorization')
        role = 'recipient' if is_auth else 'spender'
        address = msg['to'] if is_auth else msg['spender']
        if kind in ('Permit', 'TransferWithAuthorization', 'ReceiveWithAuthorization'):
            token = doc['domain'].get('verifyingContract')
            if not isinstance(token, str) or not re.match(r'\A0x[0-9a-fA-F]{40}\Z', token):
                token = 'none'
            amount = number(entry['value'])
        else:
            token = entry['token']
            amount = number(entry['amount'])
        width = 160 if kind in ('PermitSingle', 'PermitBatch') else 256
        if amount == 2 ** width - 1:
            findings.append(('unlimited', 'grant ' + str(index) + ': amount is the maximum of uint' + str(width)))
        if width == 160:
            limits = [('expiration', number(entry['expiration'])), ('sigDeadline', number(msg['sigDeadline']))]
        else:
            field = 'validBefore' if is_auth else 'deadline'
            limits = [(field, number(msg[field]))]
        line = 'grant {}: {}: {} {}, token {}, amount {}'.format(index, kind, role, address, token, amount)
        if is_auth:
            line += ', validAfter {}'.format(number(msg['validAfter']))
        for field, value in limits:
            if field == 'expiration' and value == 0:
                line += ', expiration current block only'
                continue
            line += ', {} {}'.format(field, value)
            delta = value - now
            if delta > max_window:
                findings.append(('long-lived', 'grant {}: {} is {} seconds after --now, above the window {}'.format(index, field, delta, max_window)))
        lines.append(line)
    return lines, findings
