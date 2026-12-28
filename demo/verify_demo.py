#!/usr/bin/env python3
"""Drive a fresh demo or inspect a completed one. This script only calls loopback."""
import argparse
import json
from pathlib import Path
import time
from urllib.request import Request, build_opener, ProxyHandler

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--port', type=int, default=8787)
parser.add_argument('--drive', action='store_true', help='Run the ten steps on a fresh local chain')
parser.add_argument('--output', type=Path, help='Save public evidence only')
args = parser.parse_args()
if not __debug__:
    parser.error('Assertions must be enabled')
endpoint = f'http://127.0.0.1:{args.port}/api/'
client = build_opener(ProxyHandler({}))


def rpc(path, body=None, token=None):
    headers = {'Content-Type': 'application/json', 'X-Demo-Token': token} if body is not None else {}
    data = json.dumps(body).encode() if body is not None else None
    with client.open(Request(endpoint + path, data=data, headers=headers), timeout=20) as response:
        return json.load(response)


def idle():
    until = time.monotonic() + 250
    while time.monotonic() < until:
        state = rpc('state')
        if not state['busy']:
            assert not state['error'], state['error']
            return state
        time.sleep(.6)
    raise TimeoutError('Local chain did not finish the requested action')


state = idle()
if args.drive:
    assert state['completed'] == 0, 'Reset the local chain before driving the demo'
    for step in range(1, 11):
        rpc('step', {'step': step}, state['token'])
        state = idle()
        assert state['completed'] == step
        print('Step', step, 'LIB', state['lib'], state['blockSigning'], state['finality'], flush=True)
        if step in (1, 3, 5):
            assert (state['blockSigning'], state['finality']) == ('K1', 'BLS')
        if step in (7, 8, 9, 10):
            assert (state['blockSigning'], state['finality']) == ('MLDSA87', 'MLDSA87')
        assert state['pqEnabled'] == (step >= 3)
        assert state['retired'] == (step >= 9)
        assert (state['greeting'] or {}).get('count', 0) == [0, 1, 1, 1, 2, 2, 2, 4, 4, 5][step - 1]

assert state['phase'] == 'complete' and state['completed'] == 10
assert state['account'] == 'alice' and state['retired'] and state['pqEnabled']
assert {k['algorithm'] for k in state['keys'] if k['registered']} == {'K1', 'MLDSA87'}
assert {k['algorithm'] for k in state['keys'] if k['enabled']} == {'MLDSA87'}
events = list(reversed(state['events']))
assert {e['step'] for e in events} >= set(range(1, 11))
proofs, calls, receipts = [], [], []
for event in events:
    if event['step'] in (1, 7):
        sample = rpc('block/' + str(event['block']))
        assert sample['verified'] and sample['verifiedNodes'] == 5
        assert sample['qcVotes'] >= sample['threshold'] == 3
        assert sample['qcSignatures'] == (1 if sample['finality'] == 'BLS' else sample['qcVotes'])
        proofs.append(sample)
    if not event['txId']:
        continue
    tx = rpc('tx/' + event['txId'])
    block = rpc('block/' + str(event['block']))
    assert tx['block'] == block['number'] <= state['lib'] and tx['id'] == event['txId']
    assert tx['algorithms'] == [event['algorithm']]
    assert any(item['id'] == tx['id'] for item in block['transactionsList'])
    if tx['actions'][0]['account'] == 'hello' and event['step']:
        assert tx['actions'][0]['name'] == 'hi' and tx['actions'][0]['authorization'] == ['alice@active']
        calls.append((event['step'], event['algorithm']))
    receipts.append({'id': tx['id'], 'block': tx['block'], 'actions': [a['name'] for a in tx['actions']],
                     'algorithm': event['algorithm']})
assert [(p['algorithm'], p['finality']) for p in proofs] == [('K1', 'BLS'), ('MLDSA87', 'MLDSA87')]
assert calls == [(2, 'K1'), (5, 'MLDSA87'), (8, 'K1'), (8, 'MLDSA87'), (10, 'MLDSA87')]
assert any(e['step'] == 10 and e['code'] == 3010017 and e['algorithm'] == 'K1'
           and e['status'] == 'rejected' and e['txId'] is None for e in events)
assert state['greeting']['count'] >= 5
if args.output:
    fields = ('chainId', 'head', 'lib', 'finality', 'blockSigning', 'completed', 'greeting', 'events')
    result = {field: state[field] for field in fields}
    result.update(proofs=proofs, transactions=receipts)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
print('10 steps verified,', len(receipts), 'confirmed transactions,', len(calls), 'scripted hello calls, K1 rejected with 3010017')
