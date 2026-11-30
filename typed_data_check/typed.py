import json
import re
from typing import Any, Dict, List, Optional, Tuple
from .load import InputError

Finding = Tuple[str, str]
ATOMS = {'address', 'bool', 'bytes', 'string'} | {'bytes' + str(n) for n in range(1, 33)} | {p + str(n) for p in ('int', 'uint') for n in range(8, 257, 8)}


def escape(value: str) -> str:
    return value[:40].encode('unicode_escape').decode('ascii') + ('...' if len(value) > 40 else '')


def reject_json_constant(_value: str) -> None:
    raise ValueError('non-standard JSON constant')


def parse_json(text: str) -> dict:
    if not text.strip(' \t\r\n'):
        raise InputError('input is empty')
    try:
        result = json.loads(text, parse_constant=reject_json_constant)
    except (ValueError, RecursionError):
        raise InputError('not valid JSON')
    if not isinstance(result, dict):
        raise InputError('top level is not an object')
    return result


def number(value: Any) -> Optional[int]:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        if re.match(r'\A-?[0-9]{1,100}\Z', value):
            return int(value, 10)
        if re.match(r'\A-?0x[0-9a-fA-F]{1,100}\Z', value):
            return int(value, 16)
    return None


def type_parts(text: str) -> Optional[Tuple[str, List[str]]]:
    found = re.match(r'\A([^\[\]]+)((?:\[(?:[0-9]+)?\])*)\Z', text)
    if not found:
        return None
    return found.group(1), re.findall(r'\[([0-9]*)\]', found.group(2))


def check_request(doc: dict, chain_id: Optional[int]) -> List[Finding]:
    findings: List[Finding] = []
    def bad(detail: str) -> None:
        findings.append(('malformed', detail))
    kinds = [('types', dict, 'object'), ('primaryType', str, 'string'), ('domain', dict, 'object'), ('message', dict, 'object')]
    for key, kind, label in kinds:
        if key not in doc:
            bad(key + ' is missing')
        elif not isinstance(doc[key], kind):
            bad(key + ' is not an ' + label if label == 'object' else key + ' is not a ' + label)
    types = doc.get('types')
    if not isinstance(types, dict):
        return findings
    if 'EIP712Domain' not in types:
        bad('types.EIP712Domain is missing')
    primary = doc.get('primaryType')
    if isinstance(primary, str) and primary not in types:
        bad('primaryType ' + escape(primary) + ' is not in types')
    usable: Dict[str, bool] = {}
    for name in sorted(types):
        members = types[name]
        usable[name] = isinstance(members, list)
        if not re.match(r'\A[A-Za-z_\x24][A-Za-z0-9_\x24]*\Z', name):
            bad('type ' + escape(name) + ' has an invalid identifier')
            usable[name] = False
        if not isinstance(members, list):
            bad('type ' + escape(name) + ' is not a list of members')
            continue
        seen_members = set()
        for i, member in enumerate(members, 1):
            if not isinstance(member, dict) or not isinstance(member.get('name'), str) or not isinstance(member.get('type'), str):
                bad('type ' + escape(name) + ' member ' + str(i) + ' is not an object with name and type')
                usable[name] = False
                continue
            member_name, text = member['name'], member['type']
            if not re.match(r'\A[A-Za-z_\x24][A-Za-z0-9_\x24]*\Z', member_name):
                bad('type ' + escape(name) + ' member ' + escape(member_name) + ' has an invalid identifier')
                usable[name] = False
            if member_name in seen_members:
                bad('type ' + escape(name) + ' repeats member ' + escape(member_name))
                usable[name] = False
            seen_members.add(member_name)
            parts = type_parts(text)
            prefix = 'type ' + escape(name) + ' member ' + escape(member_name)
            if parts and parts[0] in ('uint', 'int'):
                bad(prefix + ' uses the alias ' + parts[0])
                usable[name] = False
            elif not parts or (parts[0] not in ATOMS and parts[0] not in types):
                bad(prefix + ' has unknown type ' + escape(text))
                usable[name] = False

    def value_check(value: Any, base: str, arrays: List[str], path: str, chain: Tuple[str, ...], depth: int) -> None:
        if depth > 64:
            bad(path + ' is nested deeper than 64 levels')
            return
        if arrays:
            if not isinstance(value, list):
                bad(path + ' is not an array')
                return
            size = arrays[-1]
            if size and (size.lstrip('0') or '0') != str(len(value)):
                bad(path + ' has ' + str(len(value)) + ' items but the type says ' + size)
            for i, item in enumerate(value):
                value_check(item, base, arrays[:-1], path + '[' + str(i) + ']', chain, depth + (1 if len(arrays) > 1 or base not in ATOMS else 0))
            return
        if base not in ATOMS:
            if not usable.get(base, False):
                return
            if base in chain:
                bad(path + ' repeats the type ' + escape(base) + ' on its own path')
                return
            struct_check(value, base, path, chain + (base,), depth)
        elif base == 'address':
            if not isinstance(value, str) or not re.match(r'\A0x[0-9a-fA-F]{40}\Z', value):
                bad(path + ' is not an address')
        elif base == 'bool':
            if not isinstance(value, bool):
                bad(path + ' is not true or false')
        elif base == 'string':
            if not isinstance(value, str):
                bad(path + ' is not a string')
        elif base.startswith('bytes'):
            width = base[5:]
            if not isinstance(value, str) or not re.match(r'\A0x(?:[0-9a-fA-F]{2})*\Z', value) or (width and len(value) != 2 + 2 * int(width)):
                bad(path + (' is not ' + width + ' bytes of hex' if width else ' is not hex bytes'))
        else:
            n = number(value)
            width = int(base[4:] if base.startswith('uint') else base[3:])
            low = 0 if base.startswith('uint') else -(2 ** (width - 1))
            high = 2 ** width - 1 if low == 0 else 2 ** (width - 1) - 1
            if n is None:
                bad(path + ' is not a number')
            elif not low <= n <= high:
                bad(path + ' is out of range for ' + base)

    def struct_check(value: Any, name: str, path: str, chain: Tuple[str, ...], depth: int) -> None:
        if not isinstance(value, dict):
            bad(path + ' is not an object')
            return
        members = types[name]
        declared = set()
        for member in members:
            key = member['name']
            declared.add(key)
            child = path + '.' + escape(key)
            if key not in value:
                bad(child + ' is missing')
            elif path == 'message' and primary in ('PermitWitnessTransferFrom', 'PermitBatchWitnessTransferFrom') and key == 'witness':
                continue
            else:
                base, arrays = type_parts(member['type'])
                value_check(value[key], base, arrays, child, chain, depth + (1 if arrays or base not in ATOMS else 0))
        for key in sorted(value):
            if key not in declared:
                bad(path + '.' + escape(key) + ' is not declared')

    for key, name in [('domain', 'EIP712Domain'), ('message', primary)]:
        if isinstance(name, str) and usable.get(name, False) and key in doc:
            struct_check(doc[key], name, key, (name,), 0)
    if chain_id is not None and usable.get('EIP712Domain', False) and isinstance(doc.get('domain'), dict):
        if not any(m['name'] == 'chainId' for m in types['EIP712Domain']):
            findings.append(('no-chain-id', 'domain type has no chainId member'))
        else:
            member = next(m for m in types['EIP712Domain'] if m['name'] == 'chainId')
            if member['type'] != 'uint256':
                bad('domain chainId must have type uint256 for chain comparison')
            else:
                n = number(doc['domain'].get('chainId'))
                if n is not None and 0 <= n < 2 ** 256 and n != chain_id:
                    findings.append(('chain-mismatch', 'domain chainId ' + str(n) + ' is not ' + str(chain_id)))
    return findings
