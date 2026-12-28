#!/usr/bin/env python3
"""Verify saved canonical receipts, governance decisions, policy data and raw QCs offline."""
import argparse
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('results', type=Path)
    parser.add_argument('--wharfkit', type=Path, required=True)
    parser.add_argument('--node', default='node')
    args = parser.parse_args()
    if not __debug__:
        parser.error('Assertions must be enabled')

    result = json.loads(args.results.read_bytes())
    assert result['status'] == 'passed' and all(check['passed'] for check in result['cases'])
    assert all(p['exit_code'] == 0 for p in result['process_exit_codes'])
    pin = result['deployment']['contracts']['eosio']
    assert result['chain_id'] != result['deployment']['chain_id']
    assert all(result['before_upgrade'][field] == pin[field] for field in ('code_hash', 'abi_hash'))
    assert result['installed']['eosio']['code_hash'] != pin['code_hash']
    ids = set()
    for row in result['transactions']:
        assert row['id'] not in ids
        ids.add(row['id'])
        assert row['canonical_nodes'] == list(range(5))
        assert int(row['canonical_block_id'][:8], 16) == row['block_num']
        if 'signatures' in row:
            assert row['signatures'] == row['canonical_signatures']
    votes = result['governance']
    assert [vote['algorithm'] for vote in votes] == [1, 2, 3, 4, 1]
    for vote in votes:
        assert len(set(vote['approvals'])) == 3 and len(vote['policy_digest']) == 64
        assert {vote['propose'], vote['exec'], *vote['approvals']} <= ids
    expected = [('mlbig', 'MLDSA87'), ('rotate', 'MLDSA87'), ('falbig', 'FALCON1024'),
                ('mlsmall', 'MLDSA65'), ('falsmall', 'FALCON512'), ('mlback', 'MLDSA87'),
                ('election', 'MLDSA87')]
    driver = HERE.parent / 'four-pq/driver.mjs'
    assert len(result['policies']) == len(result['consensus_proofs']) == len(expected)
    previous = {}
    for i, (stage, alg) in enumerate(expected):
        item = result['policies'][i]
        proof = result['consensus_proofs'][i]
        state = proof['state']
        assert item['stage'] == stage == proof['stage']
        policy = item['policy']
        assert state['active_finalizer_policy'] == policy and not state.get('pending_finalizer_policy')
        assert policy['generation'] == i + 2 and int(policy['threshold']) == 3
        members = {m['description']: m['public_key'] for m in policy['finalizers'] if int(m['weight']) == 1}
        assert sorted(members) == ['pqa', 'pqb', 'pqc', 'pqe' if stage == 'election' else 'pqd']
        assert all(key.startswith('PUB_' + alg + '_') for key in members.values())
        if stage in ('rotate', 'election'):
            unchanged = {bp for bp in members if members[bp] == previous.get(bp)}
            assert unchanged == ({'pqb', 'pqc', 'pqd'} if stage == 'rotate' else {'pqa', 'pqb', 'pqc'})
        previous = members
        request = {'command': 'verify-qc', 'qc': proof['qc'], 'state': state, 'chainId': result['chain_id']}
        raw = subprocess.check_output([args.node, driver, '--wharfkit', args.wharfkit.resolve()],
                                      input=json.dumps(request), text=True, timeout=60)
        verified = json.loads(raw)
        assert verified['ok'] and not verified['requests'] and verified['blockId'] == state['block_id']
        assert verified['proofs'] == proof['verified']['proofs']
        assert [p['algorithm'] for p in verified['proofs']] == [alg]
        print(stage, alg, 'generation', policy['generation'], 'QC block', verified['blockNum'])
    print('PASS', len(ids), 'transactions,', len(votes), 'governance changes and', len(expected), 'QCs')


if __name__ == '__main__':
    main()
