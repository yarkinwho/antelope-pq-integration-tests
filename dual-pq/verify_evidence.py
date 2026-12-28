#!/usr/bin/env python3
"""Recheck dual PQ transactions, sampled votes and QC extensions with the local WharfKit driver."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('evidence', type=Path)
    parser.add_argument('--wharfkit', type=Path, required=True)
    args = parser.parse_args()

    def read(name):
        return json.loads((args.evidence / name).read_bytes())

    def verify(command, **payload):
        payload.update(command=command, chainId=result['chain_id'])
        process = subprocess.run(['node', str(Path(__file__).with_name('driver.mjs')),
                                  '--wharfkit', str(args.wharfkit.resolve())],
                                 input=json.dumps(payload), text=True, capture_output=True, timeout=60)
        response = json.loads(process.stdout)
        if process.returncode or not response['ok']:
            raise RuntimeError(response.get('error', 'Verification failed'))
        return response

    manifest = read('manifest.json')
    for name, checksum in manifest['evidence_sha256'].items():
        assert Path(name).name == name
        assert hashlib.sha256((args.evidence / name).read_bytes()).hexdigest() == checksum, name
    result = read('results.json')
    assert result['status'] == 'passed' and result['private_test_material_removed']
    assert all(case['passed'] for case in result['cases'])
    records = result['transactions'] + result['native_transactions'] + result['intrinsic_transactions']
    transactions = verify('verify-transactions', records=records, publicKeys=read('public-keys.json'))
    assert transactions['total'] == len(records) and transactions['counts'] == result['independent_transactions']['counts']
    states = read('verified-states.json')
    extensions = read('verified-extensions.json')
    votes = read('verified-vote-sample.json')
    checked = verify('verify-votes', votes=votes, states=states)
    assert checked['unavailable'] == 0 and sum(checked['counts'].values()) == len(votes)
    assert checked['counts'] == result['independent_votes']['counts']
    for expected in result['independent_verification']:
        extension = extensions[expected['containing_block']]
        qc = verify('verify-qc', qc=extension['qc'], state=states[expected['blockId']])
        assert all(qc[key] == expected[key] for key in ('blockNum', 'blockId', 'bytes', 'proofs'))
    assert len(extensions) == len(result['independent_verification']) > 0
    print(json.dumps({'verified_transactions': transactions['counts'], 'verified_votes': checked['counts'],
                      'verified_qcs': len(extensions)}))


if __name__ == '__main__':
    main()
