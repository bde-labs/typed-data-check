import copy
import inspect
import io
import json
import unittest
from typing import Any, Dict, List, Tuple
from unittest.mock import patch
from typed_data_check import cli, grants, load, typed
from typed_data_check.load import InputError
from typed_data_check.report import render


def sample(name: str) -> dict:
    with open('samples/' + name + '.json', 'r', encoding='utf-8') as source:
        return json.load(source)


def request(field_type: str, value: Any) -> dict:
    return {'types': {'EIP712Domain': [], 'T': [{'name': 'x', 'type': field_type}]}, 'primaryType': 'T', 'domain': {}, 'message': {'x': value}}


def details(doc: dict) -> List[str]:
    return [detail for _, detail in typed.check_request(doc, None)]


class LoadingTests(unittest.TestCase):
    def test_read_bom_removed(self) -> None:
        self.assertEqual(load.decode_text(b'\xef\xbb\xbfabc'), 'abc')

    def test_read_not_utf8_raises(self) -> None:
        with self.assertRaises(InputError): load.decode_text(b'\xff')

    def test_read_exactly_1048576_bytes_ok(self) -> None:
        self.assertEqual(len(load.decode_text(b'a' * 1048576)), 1048576)

    def test_read_1048577_bytes_raises(self) -> None:
        with self.assertRaises(InputError): load.decode_text(b'a' * 1048577)

    def test_read_oserror_raises(self) -> None:
        def fail(path: str, limit: int) -> bytes:
            raise OSError()
        with self.assertRaisesRegex(InputError, 'cannot read input'): load.read_text('x', fail)

    def test_no_fullmatch_or_dollar_anchor_in_source(self) -> None:
        for module in (typed, grants, cli, load):
            source = inspect.getsource(module)
            self.assertNotIn('full' + 'match', source)
            self.assertNotIn('$', source)

    def test_parse_ok(self) -> None:
        self.assertEqual(typed.parse_json('{"x":1}'), {'x': 1})

    def test_parse_empty_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'input is empty'): typed.parse_json('')

    def test_parse_whitespace_only_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'input is empty'): typed.parse_json(' \t\n')

    def test_parse_not_json_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'not valid JSON'): typed.parse_json('{')

    def test_parse_array_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'top level is not an object'): typed.parse_json('[]')

    def test_parse_deeply_nested_raises_not_valid_json(self) -> None:
        with self.assertRaisesRegex(InputError, 'not valid JSON'): typed.parse_json('[' * 100000)

    def test_parse_last_duplicate_key_wins(self) -> None:
        self.assertEqual(typed.parse_json('{"x":1,"x":2}')['x'], 2)

    def test_escape_cut_and_escaped(self) -> None:
        self.assertEqual(typed.escape('\n' + 'a' * 40), '\\n' + 'a' * 39 + '...')


class StructureAndValueTests(unittest.TestCase):
    def test_duplicate_members_are_malformed_even_when_types_differ(self) -> None:
        for second_type in ('uint256', 'string'):
            doc = request('uint256', 1)
            doc['types']['T'].append({'name': 'x', 'type': second_type})
            self.assertIn(('malformed', 'type T repeats member x'), typed.check_request(doc, None))

    def test_duplicate_nested_members_do_not_multiply_validation(self) -> None:
        types = {'EIP712Domain': [], 'Leaf': [{'name': 'n', 'type': 'uint256'}]}
        value = {'n': 1}
        for i in range(28):
            child = 'Leaf' if i == 0 else 'T' + str(i - 1)
            types['T' + str(i)] = [{'name': 'x', 'type': child}, {'name': 'x', 'type': child}]
            value = {'x': value}
        doc = {'types': types, 'primaryType': 'T27', 'domain': {}, 'message': value}
        findings = typed.check_request(doc, None)
        self.assertEqual(sum(rule == 'malformed' and 'repeats member' in detail for rule, detail in findings), 28)

    def test_missing_each_top_level_key(self) -> None:
        for key in ('types', 'primaryType', 'domain', 'message'):
            doc = request('uint8', 1); del doc[key]
            self.assertIn(key + ' is missing', details(doc))

    def test_top_level_wrong_kinds(self) -> None:
        doc = {key: None for key in ('types', 'primaryType', 'domain', 'message')}
        self.assertEqual(len(details(doc)), 4)

    def test_missing_eip712domain(self) -> None:
        doc = request('uint8', 1); del doc['types']['EIP712Domain']
        self.assertIn('types.EIP712Domain is missing', details(doc))

    def test_primary_type_not_in_types(self) -> None:
        doc = request('uint8', 1); doc['primaryType'] = 'missing'
        self.assertIn('primaryType missing is not in types', details(doc))

    def test_member_not_object(self) -> None:
        doc = request('uint8', 1); doc['types']['T'] = [1]
        self.assertIn('type T member 1 is not an object with name and type', details(doc))

    def test_member_missing_name_or_type(self) -> None:
        doc = request('uint8', 1); doc['types']['T'] = [{'name': 'x'}]
        self.assertIn('type T member 1 is not an object with name and type', details(doc))

    def test_type_not_a_list(self) -> None:
        doc = request('uint8', 1); doc['types']['T'] = {}
        self.assertIn('type T is not a list of members', details(doc))

    def test_alias_uint_and_int_rejected(self) -> None:
        for name in ('uint', 'int'):
            self.assertIn('type T member x uses the alias ' + name, details(request(name, 1)))

    def test_unknown_base_type(self) -> None:
        self.assertIn('type T member x has unknown type nope', details(request('nope', 1)))

    def test_bytes33_and_uint7_and_uint264_rejected(self) -> None:
        for name in ('bytes33', 'uint7', 'uint264'):
            self.assertTrue(any('unknown type' in d for d in details(request(name, 1))))

    def test_every_atomic_type_accepted(self) -> None:
        for name in typed.ATOMS:
            self.assertFalse(any('unknown type' in d for d in details(request(name, None))))

    def test_array_suffixes_accepted(self) -> None:
        for name in ('uint8[]', 'uint8[3]', 'uint8[][2]'):
            self.assertFalse(any('unknown type' in d for d in details(request(name, []))))

    def test_bad_bracket_text_rejected(self) -> None:
        for name in ('uint8[', 'uint8[x]', '[]'):
            self.assertTrue(any('unknown type' in d for d in details(request(name, None))))

    def test_struct_type_names_accepted_as_member_type(self) -> None:
        doc = request('Other', {}); doc['types']['Other'] = []
        self.assertEqual(details(doc), [])

    def test_structure_names_escaped_and_cut(self) -> None:
        doc = request('bad\n' + 'x' * 40, 1)
        self.assertIn('\\n', details(doc)[0]); self.assertIn('...', details(doc)[0])

    def test_structure_order_sorted_types(self) -> None:
        doc = request('uint8', 1); doc['types']['z'] = 1; doc['types']['a'] = 1
        self.assertLess(details(doc).index('type a is not a list of members'), details(doc).index('type z is not a list of members'))

    def test_address_ok_any_case(self) -> None:
        self.assertEqual(details(request('address', '0x' + 'aB' * 20)), [])

    def test_address_bad_length_prefix_chars(self) -> None:
        for value in ('0x12', '0X' + 'a' * 40, '0x' + 'z' * 40):
            self.assertIn('message.x is not an address', details(request('address', value)))

    def test_uint8_range_bounds(self) -> None:
        for n in (0, 255): self.assertEqual(details(request('uint8', n)), [])
        for n in (-1, 256): self.assertIn('message.x is out of range for uint8', details(request('uint8', n)))

    def test_int8_range_bounds(self) -> None:
        for n in (-128, 127): self.assertEqual(details(request('int8', n)), [])
        for n in (-129, 128): self.assertIn('message.x is out of range for int8', details(request('int8', n)))

    def test_uint256_max_ok_and_over_fails(self) -> None:
        self.assertEqual(details(request('uint256', 2**256 - 1)), [])
        self.assertTrue(details(request('uint256', 2**256)))

    def test_number_forms(self) -> None:
        for n in (1, '12', '0xff'): self.assertEqual(details(request('uint256', n)), [])
        for n in (1.5, True, None, '0x', '1e3', '12a'): self.assertIn('message.x is not a number', details(request('uint256', n)))

    def test_bytes32_exact_length(self) -> None:
        self.assertEqual(details(request('bytes32', '0x' + 'ab' * 32)), [])
        self.assertIn('message.x is not 32 bytes of hex', details(request('bytes32', '0x12')))

    def test_bytes_even_hex_only(self) -> None:
        self.assertEqual(details(request('bytes', '0x12')), [])
        self.assertIn('message.x is not hex bytes', details(request('bytes', '0x123')))

    def test_bool_requires_json_bool(self) -> None:
        self.assertEqual(details(request('bool', True)), [])
        self.assertIn('message.x is not true or false', details(request('bool', 1)))

    def test_string_requires_string(self) -> None:
        self.assertEqual(details(request('string', 'x')), [])
        self.assertIn('message.x is not a string', details(request('string', 1)))

    def test_fixed_array_length(self) -> None:
        self.assertIn('message.x has 1 items but the type says 2', details(request('uint8[2]', [1])))

    def test_fixed_array_length_with_leading_zeros(self) -> None:
        self.assertEqual(details(request('uint8[00000000001]', [1])), [])
        self.assertEqual(details(request('uint8[' + '0' * 5000 + '1]', [1])), [])
        self.assertTrue(details(request('uint8[' + '9' * 5000 + ']', [1])))
        self.assertEqual(details(request('uint8[00000000000]', [])), [])

    def test_dynamic_array_items_checked(self) -> None:
        self.assertIn('message.x[1] is not a number', details(request('uint8[]', [1, None])))

    def test_nested_array_paths(self) -> None:
        self.assertIn('message.x[0][0] is not a number', details(request('uint8[][]', [[None]])))

    def test_struct_value_not_object(self) -> None:
        doc = request('Other', 1); doc['types']['Other'] = []
        self.assertIn('message.x is not an object', details(doc))

    def test_missing_member_reported(self) -> None:
        doc = request('uint8', 1); doc['message'] = {}
        self.assertIn('message.x is missing', details(doc))

    def test_undeclared_key_reported_sorted(self) -> None:
        doc = request('uint8', 1); doc['message'].update({'z': 1, 'a': 2})
        self.assertEqual(details(doc), ['message.a is not declared', 'message.z is not declared'])

    def test_nested_struct_paths(self) -> None:
        doc = request('Other', {'y': None}); doc['types']['Other'] = [{'name': 'y', 'type': 'uint8'}]
        self.assertIn('message.x.y is not a number', details(doc))

    def test_cyclic_type_reported_not_followed(self) -> None:
        self.assertIn('message.x repeats the type T on its own path', details(request('T', {})))

    def test_bad_type_skips_value_check(self) -> None:
        self.assertEqual(len(details(request('unknown', None))), 1)

    def test_domain_values_checked_before_message(self) -> None:
        doc = request('uint8', None); doc['types']['EIP712Domain'] = [{'name': 'x', 'type': 'bool'}]; doc['domain'] = {'x': 1}
        self.assertTrue(details(doc)[0].startswith('domain.'))

    def test_builtin_name_wins_over_colliding_struct_key(self) -> None:
        doc = request('uint256', {}); doc['types']['uint256'] = []
        self.assertIn('message.x is not a number', details(doc))

    def test_deep_struct_chain_600_types_reported_not_crashing(self) -> None:
        doc = request('T0', {}); value = doc['message']['x']
        for i in range(600):
            doc['types']['T' + str(i)] = [{'name': 'c', 'type': 'T' + str(i + 1) if i < 599 else 'uint8'}]
            value['c'] = {}; value = value['c']
        self.assertTrue(any('nested deeper than 64' in x for x in details(doc)))

    def test_nesting_depth_64_ok_65_reported(self) -> None:
        for n in (64, 65):
            value: Any = 1
            for _ in range(n): value = [value]
            result = details(request('uint8' + '[]' * n, value))
            self.assertEqual(bool(result), n == 65)

    def test_witness_value_not_checked(self) -> None:
        doc = sample('witness'); doc['message']['witness'] = None
        self.assertEqual(details(doc), [])

class DomainAndGrantTests(unittest.TestCase):
    def test_chain_id_requires_canonical_type_when_compared(self) -> None:
        for member_type, value in [('string', 'not-a-number'), ('string', '1'), ('uint8', 1), ('uint256[]', [1])]:
            with self.subTest(member_type=member_type):
                doc = {'types': {'EIP712Domain': [{'name': 'chainId', 'type': member_type}], 'X': []},
                       'primaryType': 'X', 'domain': {'chainId': value}, 'message': {}}
                self.assertIn(('malformed', 'domain chainId must have type uint256 for chain comparison'), typed.check_request(doc, 1))

    def test_struct_and_member_identifiers(self) -> None:
        for invalid in ['', 'bad name', '1x', 'x-y', 'é']:
            with self.subTest(invalid=invalid):
                doc = {'types': {'EIP712Domain': [], invalid: []}, 'primaryType': invalid, 'domain': {}, 'message': {}}
                self.assertTrue(any('invalid identifier' in d for _, d in typed.check_request(doc, None)))
                doc = {'types': {'EIP712Domain': [], 'X': [{'name': invalid, 'type': 'string'}]}, 'primaryType': 'X', 'domain': {}, 'message': {invalid: 'ok'}}
                self.assertTrue(any('invalid identifier' in d for _, d in typed.check_request(doc, None)))
        doc = {'types': {'EIP712Domain': [], '$valid_2': [{'name': '_$x2', 'type': 'string'}]}, 'primaryType': '$valid_2', 'domain': {}, 'message': {'_$x2': 'ok'}}
        self.assertEqual(typed.check_request(doc, None), [])

    def test_reject_nonstandard_json_constants(self) -> None:
        for token in ('NaN', 'Infinity', '-Infinity'):
            with self.subTest(token=token):
                with self.assertRaisesRegex(InputError, 'not valid JSON'):
                    typed.parse_json('{"extra": [' + token + ']}')

    def test_negative_hex_signed_values_and_unsigned_range(self) -> None:
        for value in ('-0x1', '-0x80', '-0x0'):
            with self.subTest(value=value):
                self.assertEqual(typed.check_request(request('int8', value), None), [])
        self.assertTrue(any('out of range for int8' in d for _, d in typed.check_request(request('int8', '-0x81'), None)))
        self.assertTrue(any('out of range for uint8' in d for _, d in typed.check_request(request('uint8', '-0x1'), None)))
        for value in ('-0x', '--0x1', '-0xg', '-0x' + 'f' * 101):
            self.assertIsNone(typed.number(value))

    def test_chain_match_no_finding(self) -> None:
        self.assertEqual(typed.check_request(sample('permit-ok'), 1), [])

    def test_chain_mismatch(self) -> None:
        self.assertIn(('chain-mismatch', 'domain chainId 1 is not 137'), typed.check_request(sample('permit-ok'), 137))

    def test_no_chain_id_member(self) -> None:
        self.assertIn(('no-chain-id', 'domain type has no chainId member'), typed.check_request(sample('no-chain'), 1))

    def test_chain_not_reported_without_flag(self) -> None:
        self.assertEqual(typed.check_request(sample('no-chain'), None), [])

    def test_chain_id_as_hex_string_compared(self) -> None:
        doc = sample('permit-ok'); doc['domain']['chainId'] = '0x05'
        self.assertIn(('chain-mismatch', 'domain chainId 5 is not 1'), typed.check_request(doc, 1))

    def test_chain_id_out_of_range_not_compared(self) -> None:
        doc = sample('permit-ok'); doc['domain']['chainId'] = -1
        self.assertFalse(any(rule == 'chain-mismatch' for rule, _ in typed.check_request(doc, 1)))

    def test_permit_one_grant(self) -> None:
        self.assertEqual(len(grants.grant_report(sample('permit-ok'), 1700000000, 3600)[0]), 1)

    def test_permit2_single_one_grant(self) -> None:
        self.assertEqual(len(grants.grant_report(sample('permit2-single-ok'), 1700000000, 3600)[0]), 1)

    def test_permit2_batch_one_grant_per_detail(self) -> None:
        doc = sample('permit2-single-ok'); doc['primaryType'] = 'PermitBatch'; doc['types']['PermitBatch'] = copy.deepcopy(doc['types']['PermitSingle']); doc['types']['PermitBatch'][0]['type'] += '[]'; doc['message']['details'] = [doc['message']['details']] * 2
        self.assertEqual(len(grants.grant_report(doc, 1700000000, 3600)[0]), 2)

    def test_permit_transfer_from_one_grant(self) -> None:
        doc = sample('batch-ok'); doc['primaryType'] = 'PermitTransferFrom'; doc['types']['PermitTransferFrom'] = copy.deepcopy(doc['types']['PermitBatchTransferFrom']); doc['types']['PermitTransferFrom'][0]['type'] = 'TokenPermissions'; doc['message']['permitted'] = doc['message']['permitted'][0]
        self.assertEqual(len(grants.grant_report(doc, 1700000000, 3600)[0]), 1)

    def test_permit_batch_transfer_from_one_grant_per_entry(self) -> None:
        self.assertEqual(len(grants.grant_report(sample('batch-ok'), 1700000000, 3600)[0]), 2)

    def test_authorization_reports_both_validity_bounds(self) -> None:
        for kind in ('TransferWithAuthorization', 'ReceiveWithAuthorization'):
            with self.subTest(kind=kind):
                doc = sample('auth-ok')
                doc['types'][kind] = copy.deepcopy(doc['types']['TransferWithAuthorization'])
                doc['primaryType'] = kind
                doc['message']['validAfter'] = 1700000005
                lines, findings = grants.grant_report(doc, 1700000000, 3600)
                self.assertIn('validAfter 1700000005, validBefore 1700000060', lines[0])
                self.assertEqual(findings, [])

    def test_authorization_hex_bounds_and_window(self) -> None:
        for kind in ('TransferWithAuthorization', 'ReceiveWithAuthorization'):
            for delta in (3600, 3601):
                with self.subTest(kind=kind, delta=delta):
                    doc = sample('auth-ok')
                    doc['types'][kind] = copy.deepcopy(doc['types']['TransferWithAuthorization'])
                    doc['primaryType'] = kind
                    doc['message']['validAfter'] = hex(1700000005)
                    doc['message']['validBefore'] = hex(1700000000 + delta)
                    lines, findings = grants.grant_report(doc, 1700000000, 3600)
                    self.assertIn('validAfter 1700000005, validBefore ' + str(1700000000 + delta), lines[0])
                    self.assertEqual([rule for rule, _ in findings], ['long-lived'] if delta == 3601 else [])

    def test_transfer_with_authorization_recipient(self) -> None:
        self.assertIn('recipient ', grants.grant_report(sample('auth-ok'), 1700000000, 3600)[0][0])

    def test_receive_with_authorization_recipient(self) -> None:
        doc = sample('auth-ok'); doc['primaryType'] = 'ReceiveWithAuthorization'; doc['types']['ReceiveWithAuthorization'] = doc['types']['TransferWithAuthorization']
        self.assertIn('recipient ', grants.grant_report(doc, 1700000000, 3600)[0][0])

    def test_permit_token_is_verifying_contract_or_none(self) -> None:
        doc = sample('permit-ok'); self.assertIn('token 0x1111', grants.grant_report(doc, 1700000000, 3600)[0][0]); doc['domain']['verifyingContract'] = None
        self.assertIn('token none', grants.grant_report(doc, 1700000000, 3600)[0][0])

    def test_expiration_zero_current_block_only(self) -> None:
        self.assertIn('expiration current block only', grants.grant_report(sample('permit2-single-ok'), 1700000000, 3600)[0][0])

    def test_unlimited_uint256(self) -> None:
        self.assertEqual(grants.grant_report(sample('grant-bad'), 1700000000, 3600)[1][0][0], 'unlimited')

    def test_unlimited_uint160_for_permit2(self) -> None:
        doc = sample('permit2-single-ok'); doc['message']['details']['amount'] = 2**160 - 1
        self.assertIn('uint160', grants.grant_report(doc, 1700000000, 3600)[1][0][1])

    def test_unlimited_not_flagged_one_below_max(self) -> None:
        doc = sample('grant-bad'); doc['message']['value'] -= 1
        self.assertFalse(any(x[0] == 'unlimited' for x in grants.grant_report(doc, 1700000000, 3600)[1]))

    def test_long_lived_over_window(self) -> None:
        self.assertTrue(any(x[0] == 'long-lived' for x in grants.grant_report(sample('grant-bad'), 1700000000, 3600)[1]))

    def test_long_lived_exactly_window_not_flagged(self) -> None:
        self.assertFalse(any(x[0] == 'long-lived' for x in grants.grant_report(sample('grant-bad'), 1700000000, 100000)[1]))

    def test_long_lived_custom_window(self) -> None:
        self.assertTrue(any(x[0] == 'long-lived' for x in grants.grant_report(sample('permit-ok'), 1700000000, 599)[1]))

    def test_expired_limit_not_flagged(self) -> None:
        self.assertEqual(grants.grant_report(sample('permit-ok'), 1800000000, 0)[1], [])

    def test_permit2_both_limits_checked(self) -> None:
        doc = sample('permit2-single-ok'); doc['message']['details']['expiration'] = 1700010000; doc['message']['sigDeadline'] = 1700010000
        self.assertEqual(len(grants.grant_report(doc, 1700000000, 3600)[1]), 2)

    def test_now_required_with_grant(self) -> None:
        with self.assertRaises(InputError): grants.grant_report(sample('permit-ok'), None, 3600)

    def test_now_not_required_for_witness(self) -> None:
        self.assertEqual(grants.grant_report(sample('witness'), None, 3600)[0], [])

    def test_now_not_required_for_unknown_primary_type(self) -> None:
        self.assertEqual(grants.grant_report(request('uint8', 1), None, 3600), ([], []))

    def test_witness_unrecognized_with_token_fields(self) -> None:
        self.assertIn('amount 99', grants.grant_report(sample('witness'), None, 3600)[1][0][1])

    def test_empty_batch_witness_is_unrecognized(self) -> None:
        doc = sample('witness')
        doc['primaryType'] = 'PermitBatchWitnessTransferFrom'
        doc['types'][doc['primaryType']] = copy.deepcopy(doc['types']['PermitWitnessTransferFrom'])
        doc['types'][doc['primaryType']][0]['type'] += '[]'
        doc['message']['permitted'] = []
        self.assertEqual(typed.check_request(doc, None), [])
        lines, findings = grants.grant_report(doc, None, 3600)
        self.assertEqual(lines, [])
        self.assertEqual(findings, [('grant-unrecognized', 'PermitBatchWitnessTransferFrom carries an app-defined witness; no permitted tokens')])
        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(cli.main(['-'], out, err, io.BytesIO(json.dumps(doc).encode())), 1)
        self.assertIn('grant-unrecognized:', out.getvalue())

    def test_batch_witness_one_finding_per_entry(self) -> None:
        doc = sample('witness'); doc['primaryType'] = 'PermitBatchWitnessTransferFrom'; doc['types'][doc['primaryType']] = copy.deepcopy(doc['types']['PermitWitnessTransferFrom']); doc['types'][doc['primaryType']][0]['type'] += '[]'
        first = doc['message']['permitted']
        second = {'token': '0x' + '22' * 20, 'amount': '7'}
        doc['message']['permitted'] = [first, second]
        lines, findings = grants.grant_report(doc, None, 3600)
        self.assertEqual(lines, [])
        self.assertEqual(len(findings), 2)
        self.assertIn('token ' + first['token'] + ' amount 99', findings[0][1])
        self.assertIn('token ' + second['token'] + ' amount 7', findings[1][1])
        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(cli.main(['-'], out, err, io.BytesIO(json.dumps(doc).encode())), 1)
        self.assertIn('summary: 2 findings, 0 grants', out.getvalue())

    def test_layout_mismatch_dai_style_permit(self) -> None:
        doc = sample('permit-ok'); doc['types']['Permit'][2]['name'] = 'allowed'
        self.assertEqual(grants.grant_report(doc, None, 3600)[1][0][0], 'grant-unrecognized')

    def test_layout_member_order_ignored(self) -> None:
        doc = sample('permit-ok'); doc['types']['Permit'].reverse()
        self.assertEqual(len(grants.grant_report(doc, 1700000000, 3600)[0]), 1)

    def test_layout_duplicate_identical_pairs_are_rejected(self) -> None:
        for sample_name, names in [('permit-ok', ['Permit']), ('permit2-single-ok', ['PermitSingle', 'PermitDetails']), ('batch-ok', ['PermitBatchTransferFrom', 'TokenPermissions']), ('witness', ['PermitWitnessTransferFrom', 'TokenPermissions'])]:
            doc = sample(sample_name)
            for name in names:
                with self.subTest(sample=sample_name, duplicated_type=name):
                    doc = sample(sample_name)
                    doc['types'][name].append(copy.deepcopy(doc['types'][name][0]))
                    self.assertTrue(any('repeats member' in detail for detail in details(doc)))
                    lines, findings = grants.grant_report(doc, 1700000000, 3600)
                    self.assertEqual(lines, [])
                    self.assertIn('grant-unrecognized', [rule for rule, _ in findings])

    def test_layout_duplicate_name_with_different_type_rejected(self) -> None:
        doc = sample('permit-ok')
        doc['types']['Permit'].append({'name': 'value', 'type': 'uint8'})
        self.assertEqual(grants.grant_report(doc, 1700000000, 3600)[1][0][0], 'grant-unrecognized')

    def test_witness_with_bad_witness_value_still_grant_unrecognized(self) -> None:
        doc = sample('witness'); doc['message']['witness'] = []
        self.assertEqual(details(doc), []); self.assertEqual(grants.grant_report(doc, None, 3600)[1][0][0], 'grant-unrecognized')

    def test_check_request_and_grant_report_never_raise(self) -> None:
        documents = []
        doc = sample('permit-ok'); doc['types']['uint256'] = []; doc['message']['value'] = {}; documents.append(doc)
        doc = request('T0', {}); value = doc['message']['x']
        for i in range(600):
            doc['types']['T' + str(i)] = [{'name': 'c', 'type': 'T' + str(i + 1) if i < 599 else 'uint8'}]
            value['c'] = {}; value = value['c']
        documents.append(doc)
        doc = sample('permit-ok'); doc['message']['value'] = {}; doc['message']['deadline'] = {}; documents.append(doc)
        for doc in documents:
            findings = typed.check_request(doc, 1)
            if not any(rule == 'malformed' for rule, _ in findings):
                grants.grant_report(doc, 1700000000, 3600)
            self.assertTrue(any(rule == 'malformed' for rule, _ in findings))

    def test_grant_token_none_unless_address(self) -> None:
        for declared in ('uint256', 'string', 'bytes32', 'address', 'bytes'):
            for value in (1, '\ud800', 'a\nb', '0x' + 'a' * 40, '0x' + 'a' * 64, '0x12'):
                doc = sample('permit-ok'); doc['types']['EIP712Domain'][3]['type'] = declared; doc['domain']['verifyingContract'] = value
                findings = typed.check_request(doc, 1)
                if not any(rule == 'malformed' for rule, _ in findings):
                    lines, extra = grants.grant_report(doc, 1700000000, 3600)
                    output, _ = render(findings + extra, lines); output.encode('ascii')
                    self.assertEqual('token none' in lines[0], value != '0x' + 'a' * 40)

    def test_every_leaf_kind_never_raises_and_output_is_ascii(self) -> None:
        def leaves(value: Any, path: Tuple[Any, ...] = ()) -> List[Tuple[Any, ...]]:
            if isinstance(value, dict): return [p for key, child in value.items() for p in leaves(child, path + (key,))]
            if isinstance(value, list): return [p for i, child in enumerate(value) for p in leaves(child, path + (i,))]
            return [path]
        for name in ('permit-ok', 'permit2-single-ok', 'auth-ok', 'batch-ok', 'witness', 'grant-bad'):
            original = sample(name)
            for path in leaves({'domain': original['domain'], 'message': original['message']}):
                for replacement in (None, True, 1.5, 'x', '\ud800', 'a\nb', [], {}, 10**400, -1, '0x' + 'a' * 40):
                    doc = copy.deepcopy(original); target = doc
                    for part in path[:-1]: target = target[part]
                    target[path[-1]] = replacement
                    findings = typed.check_request(doc, 1); lines: List[str] = []
                    if not any(rule == 'malformed' for rule, _ in findings):
                        lines, extra = grants.grant_report(doc, 1700000000, 3600); findings.extend(extra)
                    text, _ = render(findings, lines); text.encode('ascii')
                    self.assertTrue(all(ord(c) >= 32 for line in text.split('\n') for c in line))

    def test_layout_substruct_mismatch(self) -> None:
        doc = sample('batch-ok'); doc['types']['TokenPermissions'].pop()
        self.assertEqual(grants.grant_report(doc, None, 3600)[1][0][0], 'grant-unrecognized')

    def test_unknown_primary_type_prints_nothing(self) -> None:
        self.assertEqual(grants.grant_report(request('uint8', 1), None, 3600), ([], []))


class ReportTests(unittest.TestCase):
    def test_render_no_findings(self) -> None:
        self.assertEqual(render([], []), ('summary: 0 findings, 0 grants\n', 0))

    def test_render_findings_then_grants_then_summary(self) -> None:
        self.assertEqual(render([('x', 'y')], ['grant']), ('x: y\ngrant\nsummary: 1 findings, 1 grants\n', 1))

    def test_render_grant_lines_alone_exit_0(self) -> None:
        self.assertEqual(render([], ['grant'])[1], 0)

    def test_render_exit_1_with_findings(self) -> None:
        self.assertEqual(render([('x', 'y')], [])[1], 1)


class CliTests(unittest.TestCase):
    def run_cli(self, args: List[str], data: bytes = b'') -> Tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(args, out, err, io.BytesIO(data))
        return code, out.getvalue(), err.getvalue()

    def test_cli_permit_ok_exit_0(self) -> None:
        self.assertEqual(self.run_cli(['--chain-id', '1', '--now', '1700000000', 'samples/permit-ok.json']), (0, 'grant 1: Permit: spender 0x2222222222222222222222222222222222222222, token 0x1111111111111111111111111111111111111111, amount 1000000, deadline 1700000600\nsummary: 0 findings, 1 grants\n', ''))

    def test_cli_permit2_single_ok_exit_0(self) -> None:
        self.assertEqual(self.run_cli(['--chain-id', '1', '--now', '1700000000', 'samples/permit2-single-ok.json']), (0, 'grant 1: PermitSingle: spender 0x2222222222222222222222222222222222222222, token 0x1111111111111111111111111111111111111111, amount 500, expiration current block only, sigDeadline 1700000600\nsummary: 0 findings, 1 grants\n', ''))

    def test_cli_auth_ok_exit_0(self) -> None:
        self.assertEqual(self.run_cli(['--chain-id', '1', '--now', '1700000000', 'samples/auth-ok.json']), (0, 'grant 1: TransferWithAuthorization: recipient 0x2222222222222222222222222222222222222222, token 0x1111111111111111111111111111111111111111, amount 2500, validAfter 0, validBefore 1700000060\nsummary: 0 findings, 1 grants\n', ''))

    def test_cli_batch_ok_exit_0(self) -> None:
        self.assertEqual(self.run_cli(['--chain-id', '1', '--now', '1700000000', 'samples/batch-ok.json']), (0, 'grant 1: PermitBatchTransferFrom: spender 0x2222222222222222222222222222222222222222, token 0x1111111111111111111111111111111111111111, amount 10, deadline 1700000984\ngrant 2: PermitBatchTransferFrom: spender 0x2222222222222222222222222222222222222222, token 0x5555555555555555555555555555555555555555, amount 20, deadline 1700000984\nsummary: 0 findings, 2 grants\n', ''))

    def test_cli_grant_bad_exit_1(self) -> None:
        self.assertEqual(self.run_cli(['--now', '1700000000', 'samples/grant-bad.json']), (1, 'unlimited: grant 1: amount is the maximum of uint256\nlong-lived: grant 1: deadline is 100000 seconds after --now, above the window 3600\ngrant 1: Permit: spender 0x2222222222222222222222222222222222222222, token 0x1111111111111111111111111111111111111111, amount 115792089237316195423570985008687907853269984665640564039457584007913129639935, deadline 1700100000\nsummary: 2 findings, 1 grants\n', ''))

    def test_cli_grant_bad_wide_window(self) -> None:
        self.assertEqual(self.run_cli(['--now', '1700000000', '--max-window', '100000', 'samples/grant-bad.json']), (1, 'unlimited: grant 1: amount is the maximum of uint256\ngrant 1: Permit: spender 0x2222222222222222222222222222222222222222, token 0x1111111111111111111111111111111111111111, amount 115792089237316195423570985008687907853269984665640564039457584007913129639935, deadline 1700100000\nsummary: 1 findings, 1 grants\n', ''))

    def test_cli_witness_exit_1(self) -> None:
        self.assertEqual(self.run_cli(['--now', '1700000000', 'samples/witness.json']), (1, 'grant-unrecognized: PermitWitnessTransferFrom carries an app-defined witness; permitted token 0x1111111111111111111111111111111111111111 amount 99\nsummary: 1 findings, 0 grants\n', ''))

    def test_cli_bad_structure_exit_1(self) -> None:
        expected = ('malformed: types.EIP712Domain is missing\n'
                    'malformed: primaryType Letter is not in types\n'
                    'malformed: type Mail member amount uses the alias uint\n'
                    'malformed: type Mail member note has unknown type strng\n'
                    'malformed: type Mail member tags has unknown type bytes33[]\n'
                    'malformed: type Person member 2 is not an object with name and type\n'
                    'summary: 6 findings, 0 grants\n')
        self.assertEqual(self.run_cli(['samples/bad-structure.json']), (1, expected, ''))

    def test_cli_bad_values_exit_1(self) -> None:
        self.assertEqual(self.run_cli(['--chain-id', '1', 'samples/bad-values.json']), (1, 'malformed: domain.verifyingContract is not an address\nmalformed: message.to is not an address\nmalformed: message.count is out of range for uint8\nmalformed: message.delta is out of range for int8\nmalformed: message.hash is not 32 bytes of hex\nmalformed: message.flag is not true or false\nmalformed: message.pair has 3 items but the type says 2\nmalformed: message.body is not a string\nmalformed: message.blob is not hex bytes\nmalformed: message.missing is missing\nmalformed: message.child repeats the type Mail on its own path\nmalformed: message.extra is not declared\nchain-mismatch: domain chainId 5 is not 1\nsummary: 13 findings, 0 grants\n', ''))

    def test_cli_no_chain_exit_1(self) -> None:
        self.assertEqual(self.run_cli(['--chain-id', '1', '--now', '1700000000', 'samples/no-chain.json']), (1, 'no-chain-id: domain type has no chainId member\ngrant 1: Permit: spender 0x2222222222222222222222222222222222222222, token 0x1111111111111111111111111111111111111111, amount 1, deadline 1700000600\nsummary: 1 findings, 1 grants\n', ''))

    def test_cli_chain_mismatch_exit_1(self) -> None:
        self.assertEqual(self.run_cli(['--chain-id', '137', '--now', '1700000000', 'samples/permit-ok.json']), (1, 'chain-mismatch: domain chainId 1 is not 137\ngrant 1: Permit: spender 0x2222222222222222222222222222222222222222, token 0x1111111111111111111111111111111111111111, amount 1000000, deadline 1700000600\nsummary: 1 findings, 1 grants\n', ''))

    def test_cli_stdin_dash(self) -> None:
        self.assertEqual(self.run_cli(['-'], b'{"types":{"EIP712Domain":[],"T":[]},"primaryType":"T","domain":{},"message":{}}')[0], 0)

    def test_cli_now_required_exit_2(self) -> None:
        self.assertEqual(self.run_cli(['samples/permit-ok.json']), (2, '', 'error: --now is required for a request with a time limit\n'))

    def test_cli_option_needs_value(self) -> None:
        self.assertEqual(self.run_cli(['--now']), (2, '', 'error: --now needs a value\n'))

    def test_cli_option_not_a_whole_number(self) -> None:
        for value in ('-1', '1.5', '', '1' * 81):
            self.assertEqual(self.run_cli(['--now', value])[2], 'error: --now must be a whole number\n')

    def test_cli_option_given_twice(self) -> None:
        self.assertEqual(self.run_cli(['--now', '1', '--now', '2'])[2], 'error: --now given twice\n')

    def test_cli_unknown_option(self) -> None:
        self.assertEqual(self.run_cli(['--wrong'])[2], 'error: unknown option\n')

    def test_cli_no_file(self) -> None:
        self.assertEqual(self.run_cli([])[2], 'error: expected one FILE argument\n')

    def test_cli_two_files(self) -> None:
        self.assertEqual(self.run_cli(['one', 'two'])[2], 'error: expected one FILE argument\n')

    def test_cli_missing_file(self) -> None:
        with patch('typed_data_check.cli.read_text', side_effect=InputError('cannot read input')):
            self.assertEqual(self.run_cli(['x']), (2, '', 'error: cannot read input\n'))

    def test_cli_not_json_exit_2(self) -> None:
        self.assertEqual(self.run_cli(['-'], b'{not json'), (2, '', 'error: not valid JSON\n'))

    def test_cli_empty_stdout_on_error(self) -> None:
        self.assertEqual(self.run_cli(['-'], b'[1,2]'), (2, '', 'error: top level is not an object\n'))

    def test_cli_malformed_skips_grants(self) -> None:
        doc = sample('permit-ok'); doc['message']['value'] = {}
        code, output, _ = self.run_cli(['-'], json.dumps(doc).encode())
        self.assertEqual(code, 1); self.assertNotIn('grant 1:', output)

    def test_cli_lone_surrogate_and_control_chars_in_domain_never_printed(self) -> None:
        for value in ('\ud800', 'a\nb'):
            doc = sample('permit-ok'); doc['types']['EIP712Domain'][3]['type'] = 'string'; doc['domain']['verifyingContract'] = value
            code, output, _ = self.run_cli(['--now', '1700000000', '-'], json.dumps(doc).encode())
            self.assertEqual(code, 0); output.encode('ascii'); self.assertIn('token none', output)

    def test_cli_module_runs_as_main(self) -> None:
        self.assertIn("if __name__ == '__main__':", inspect.getsource(cli))
