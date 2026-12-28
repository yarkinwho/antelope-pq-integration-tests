#!/usr/bin/env python3
"""Verify four PQ transaction schemes, KeyID references, sampled votes and QC extensions."""
import argparse
from collections import Counter
import hashlib
from itertools import combinations
import json
from pathlib import Path
import subprocess


SCHEMES = ('MLDSA87', 'FALCON1024', 'MLDSA65', 'FALCON512')
ROTATION = ('BLS', *SCHEMES, 'MLDSA87')


def verify_permissions(result, public_keys, key_ids):
    def authority(key, weight=1):
        return {'threshold': weight, 'keys': [{'key': key, 'weight': weight}], 'accounts': [], 'waits': []}

    clients = result['clients']
    assert set(clients) == set(SCHEMES)
    assert key_ids == result['key_ids'] and len(set(key_ids.values())) == 8
    expected = {}
    for algorithm, (account, active, owner) in clients.items():
        assert all(key_ids[role].startswith('PUB_' + algorithm + 'ID_') for role in (active, owner))
        expected[account] = {'active': authority(key_ids[active]), 'owner': authority(key_ids[owner]),
                             'before': authority(key_ids[active], 2)}
        keys = result['required_keys'][algorithm]
        available = keys['request']['available_keys']
        assert len(set(available)) == 2 and public_keys[active] in available
        action, = keys['request']['transaction']['actions']
        assert action['authorization'] == [{'actor': account, 'permission': 'before'}]
        assert keys['required_keys'] == [public_keys[active]]
        assert keys['rejected_id'] == key_ids[active]
        assert keys['error'] == {'name': 'authorization_exception', 'code': 3090000}
    snapshots = result['authority_snapshots']
    assert [(s['stage'], s['node']) for s in snapshots] == [
        ('after updateauth', 0), ('snapshot restore', 4), ('full replay', 4),
        *(('final agreement', i) for i in range(5))]
    assert all(s['accounts'] == expected for s in snapshots)
    failures = [case for case in result['cases'] if case.get('expected_code') == 3050000]
    assert len(failures) == 4 * len(SCHEMES)
    for case in failures:
        assert any(error['code'] == 3050000 and error['name'] == 'action_validate_exception'
                   and all(detail in json.dumps(error) for detail in case['expected_details'])
                   for error in case['observed_errors'])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('evidence', type=Path)
    parser.add_argument('--wharfkit', type=Path, required=True)
    parser.add_argument('--raw-run', action='store_true',
                        help='Read the original local run before archiving, without a manifest')
    args = parser.parse_args()
    if not __debug__:
        parser.error('Verification requires Python assertions')

    def read(name):
        return json.loads((args.evidence / name).read_bytes())

    def verify(command, **payload):
        payload.update(command=command, chainId=result['chain_id'])
        process = subprocess.run(['node', str(Path(__file__).with_name('driver.mjs')),
                                  '--wharfkit', str(args.wharfkit.resolve())],
                                 input=json.dumps(payload), text=True, capture_output=True, timeout=120)
        response = json.loads(process.stdout)
        if process.returncode or not response['ok']:
            raise RuntimeError(response.get('error', 'Verification failed'))
        return response

    if not args.raw_run:
        manifest = read('manifest.json')
        assert {'results.json', 'public-keys.json', 'verified-vote-sample.json', 'verified-states.json',
                'verified-extensions.json'} <= set(manifest['evidence_sha256'])
        for name, checksum in manifest['evidence_sha256'].items():
            assert Path(name).name == name
            assert hashlib.sha256((args.evidence / name).read_bytes()).hexdigest() == checksum, name
    result = read('results.json')
    assert result['status'] == 'passed' and result['private_test_material_removed']
    assert all(case['passed'] for case in result['cases'])
    public_keys = read('public-keys.json')
    account_keys = {role: public_keys[role] for _, *roles in result['clients'].values() for role in roles}
    ids = verify('key-ids', publicKeys=account_keys)['keyIds']
    verify_permissions(result, public_keys, ids)
    records = []
    for category, per_scheme in [('transactions', 13), ('native_transactions', 2),
                                 ('intrinsic_transactions', 1), ('key_id_transactions', 1)]:
        sample = result[category]
        assert Counter(r['algorithm'] for r in sample) == {name: per_scheme for name in SCHEMES}
        for record in sample:
            account, active, owner = result['clients'][record['algorithm']]
            assert record['key_role'] in (active, owner)
            action, = record['transaction']['actions']
            permission = 'active' if record['key_role'] == active else 'owner'
            assert action['authorization'] == [{'actor': account, 'permission': permission}]
            if category == 'key_id_transactions':
                assert record['retained_id'] == ids[active]
        records.extend(sample)
    transactions = verify('verify-transactions', records=records, publicKeys=public_keys, keyIds=ids)
    assert transactions['total'] == len(records) and transactions['counts'] == result['independent_transactions']['counts']
    assert [(t['from'], t['to']) for t in result['transitions']] == list(zip(ROTATION, ROTATION[1:]))
    assert result['rejected_mixed_policies'] == [list(pair) for pair in combinations(SCHEMES, 2)]
    if args.raw_run:
        states = read('states.json')
        blocks = read('blocks.json')
        extensions = {}
        for expected in result['independent_verification']:
            block = blocks[expected['containing_block']]
            qc, = [raw for tag, raw in block['block_extensions'] if tag == 3]
            extensions[block['id']] = {'qc': qc, 'producer_signature': block['producer_signature']}
    else:
        states = read('verified-states.json')
        extensions = read('verified-extensions.json')
    votes = read('verified-vote-sample.json')
    checked = verify('verify-votes', votes=votes, states=states)
    assert checked['unavailable'] == 0 and sum(checked['counts'].values()) == len(votes)
    assert checked['counts'] == result['independent_votes']['counts']
    assert set(checked['counts']) == set(ROTATION) and all(checked['counts'].values())
    qc_combinations = set()
    for expected in result['independent_verification']:
        extension = extensions[expected['containing_block']]
        assert extension['producer_signature'].startswith('SIG_K1_')
        qc = verify('verify-qc', qc=extension['qc'], state=states[expected['blockId']])
        assert all(qc[key] == expected[key] for key in ('blockNum', 'blockId', 'bytes', 'proofs'))
        qc_combinations.add(tuple((p['algorithm'], p['generation']) for p in qc['proofs']))
    for change in result['transitions']:
        active = (change['from'], change['active_generation'])
        pending = (change['to'], change['new_generation'])
        assert {(active,), (active, pending), (pending,)} <= qc_combinations
    assert len(extensions) == len(result['independent_verification']) > 0
    print(json.dumps({'verified_key_ids': len(ids), 'verified_transactions': transactions['counts'], 'verified_votes': checked['counts'],
                      'verified_qcs': len(extensions)}))


if __name__ == '__main__':
    main()
