#!/usr/bin/env python3
"""Check the pinned EOS/Vaulta deployment and extract the three contracts for a local chain.

Use --source-dir to verify saved RPC responses offline, or --fetch to read public
mainnet endpoints. The ABI files are packed bytes for eosio::setabi. They cannot
be passed to cleos set contract, which expects JSON.
"""

import argparse
import base64
import hashlib
import json
from pathlib import Path
from urllib.request import Request, urlopen


CHAIN_ID = 'aca376f206b8fc25a6ed44dbdc66547c36c6c33e3a119ffbeaef943642f0e906'
HOSTS = ('eos.greymass.com', 'eos.eosusa.io')
TRANSACTION = '4bcb83604ea2ce9de5fa2b5ebc8166a981fb3a344c938415cd2b73428748f0dc'
HISTORY = 'https://eos.hyperion.eosrio.io/v2/history/get_transaction?id=' + TRANSACTION
BLOCK_NUM = 446667976
BLOCK_ID = '1a9f9cc836cb497a75d40ddcf15ede136c043495c0b806bcd3aef45fe636662f'
RELEASE = 'https://github.com/VaultaFoundation/system-contracts/releases/tag/v3.10.0'
COMMIT = '9ee8cd3d7f993534708b810dcee7e25afd057421'
# SHA-256 of the WASM, SHA-256 of the packed ABI, and last_code_update in UTC.
PINS = {
    'eosio': (
        '34cbdf2a9c41b0a182f235018753110ca2cdcdd4c274b17dd8b7ea9f444fd043',
        'dbd704dd1b7df115cf9a4c31eb98dd1336476ea5642445aa00dc8f8bb4910abc',
        '2025-07-15T16:02:28.000',
    ),
    'eosio.token': (
        '0a16e1dac533c4558698c8754f41219839ba2a2b75e517e65ea2537f76681f49',
        'b0d66b0c516dbafbee060e23db692562e852354c0f978dd9549cbed1f16a1580',
        '2024-06-01T00:00:01.500',
    ),
    'eosio.msig': (
        '337b1a49ac1880fba480232b83dff83d2dbf6b9cbee87e55393a5059899fb8a6',
        'b71b5bb8b5a23a3f06d5e0129f8190f810843e11e66c4d0aea89ba8ef26c8fa7',
        '2026-11-11T13:04:41.000',
    ),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(source_dir, filename, url, account=None):
    if source_dir is not None:
        return json.loads((source_dir / filename).read_bytes())
    data = json.dumps({'account_name': account}).encode() if account else None
    request = Request(url, data=data, headers={'Content-Type': 'application/json',
                                             'User-Agent': 'Antelope-system-contract-IT'})
    with urlopen(request, timeout=45) as response:
        return json.load(response)


def decode(value):
    return base64.b64decode(value + '=' * (-len(value) % 4), validate=True)


def read_node(source_dir, host):
    endpoint = f'https://{host}/v1/chain/'

    def rpc(method, account=None):
        filename = f'{host}-{account or "chain"}-{method}.json'
        reply = read(source_dir, filename, endpoint + method, account)
        if account:
            require(reply['account_name'] == account, f'{filename}: wrong account')
        return reply

    info = rpc('get_info')
    require(info['chain_id'] == CHAIN_ID, f'{host}: unexpected chain ID')
    require(info['last_irreversible_block_num'] >= BLOCK_NUM, f'{host}: stale head')
    source = {'url': endpoint, 'head_block_num': info['head_block_num'],
              'head_block_time': info['head_block_time'], 'head_block_id': info['head_block_id'],
              'last_irreversible_block_num': info['last_irreversible_block_num'], 'accounts': {}}
    artifacts = {}
    for account, (code_hash, abi_hash, updated) in PINS.items():
        label = f'{host} {account}'
        state = rpc('get_account', account)
        raw = rpc('get_raw_code_and_abi', account)
        hashes = rpc('get_raw_abi', account)
        wasm = decode(raw['wasm'])
        abi = decode(raw['abi'])
        require(state['last_code_update'] == updated, f'{label}: last_code_update changed')
        require(hashes['code_hash'] == code_hash == hashlib.sha256(wasm).hexdigest(),
                f'{label}: WASM hash mismatch')
        require(hashes['abi_hash'] == abi_hash == hashlib.sha256(abi).hexdigest(),
                f'{label}: ABI hash mismatch')
        require(abi == decode(hashes['abi']), f'{label}: raw ABI responses differ')
        source['accounts'][account] = {k: state[k] for k in ('head_block_num', 'head_block_time',
                                                            'last_code_update', 'privileged')}
        if account == 'eosio':
            permissions = {row['perm_name']: row['required_auth'] for row in state['permissions']}
            delegation = {'threshold': 1, 'keys': [], 'waits': [],
                          'accounts': [{'permission': {'actor': 'eosio.prods', 'permission': 'active'}, 'weight': 1}]}
            require(permissions['active'] == permissions['owner'] == delegation, f'{host}: governance delegation changed')
        artifacts[account] = (wasm, abi)
    producers = rpc('get_account', 'eosio.prods')
    active = next(row['required_auth'] for row in producers['permissions'] if row['perm_name'] == 'active')
    require(active['threshold'] == 15 and not active['keys'] and not active['waits']
            and len(active['accounts']) == 21 and all(a['weight'] == 1 and a['permission']['permission'] == 'active'
                                                      for a in active['accounts']),
            f'{host}: unexpected producer threshold or weights')
    source['governance'] = {'head_block_num': producers['head_block_num'], 'head_block_time': producers['head_block_time'],
                            'authority': 'eosio.prods@active', 'threshold': active['threshold'],
                            'producers': [row['permission']['actor'] for row in active['accounts']]}
    return source, artifacts


def verify_deployment(source_dir, wasm, abi):
    history = read(source_dir, 'deployment-transaction.json', HISTORY)
    require(history['executed'] is True and history['trx_id'] == TRANSACTION,
            'Unexpected or unsuccessful deployment transaction')
    require(history['lib'] >= BLOCK_NUM, 'Deployment was not irreversible at capture')

    def action(contract, name, target=None):
        matches = [row for row in history['actions']
                   if row['act']['account'] == contract and row['act']['name'] == name
                   and (target is None or row['act']['data'].get('account') == target)]
        require(len(matches) == 1, f'Expected one {contract}::{name} for this deployment')
        row = matches[0]
        require(row['trx_id'] == TRANSACTION and row['block_num'] == BLOCK_NUM
                and row['block_id'] == BLOCK_ID and row['@timestamp'] == PINS['eosio'][2],
                f'Unexpected block or transaction for {contract}::{name}')
        return row

    execution = action('eosio.msig', 'exec')
    proposal = execution['act']['data']
    require(proposal['proposer'] == 'proposer.vf' and proposal['proposal_name'] == 'vltransition',
            'Unexpected deployment proposal')
    code = action('eosio', 'setcode', 'eosio')
    interface = action('eosio', 'setabi', 'eosio')
    for row in (code, interface):
        require(row['creator_action_ordinal'] == execution['action_ordinal'],
                'Deployment action is not a child of the multisig execution')
    code_data = code['act']['data']
    require(code_data['vmtype'] == code_data['vmversion'] == 0, 'Unexpected WASM VM type')
    require(bytes.fromhex(code_data['code']) == wasm, 'Historical setcode differs from mainnet')
    require(bytes.fromhex(interface['act']['data']['abi']) == abi, 'Historical setabi differs from mainnet')
    return {'url': HISTORY, 'trx_id': TRANSACTION, 'block_num': BLOCK_NUM, 'block_id': BLOCK_ID,
            'timestamp': code['@timestamp'], 'proposer': proposal['proposer'],
            'proposal_name': proposal['proposal_name'], 'setcode_ordinal': code['action_ordinal'],
            'setabi_ordinal': interface['action_ordinal'], 'wasm_and_abi_match': True}


def prepare(source_dir):
    sources = []
    artifacts = None
    for host in HOSTS:
        source, current = read_node(source_dir, host)
        sources.append(source)
        if artifacts is not None:
            require(artifacts == current, 'Mainnet providers returned different bytes')
        artifacts = current
    transaction = verify_deployment(source_dir, *artifacts['eosio'])
    contracts = {}
    files = {}
    for account, (wasm, abi) in artifacts.items():
        code_hash, abi_hash, updated = PINS[account]
        files[f'{account}/{account}.wasm'] = wasm
        files[f'{account}/{account}.abi'] = abi
        contracts[account] = {'code_hash': code_hash, 'abi_hash': abi_hash, 'last_code_update': updated,
                              'wasm_bytes': len(wasm), 'abi_bytes': len(abi)}
    # The separately updated msig contract is pinned by both RPC providers.
    # Its historical transaction is recorded for reference only.
    contracts['eosio.msig']['reference_transaction'] = (
        'bc8ac2d3f010a01b7716c7f9fd763cbb1d7b449691520ca9081a58c657453c72')
    manifest = {
        'chain_id': CHAIN_ID, 'sources': sources, 'contracts': contracts,
        'deployment_transaction': transaction, 'abi_format': 'packed binary',
        'release': {
            'tag': 'v3.10.0', 'commit': COMMIT, 'url': RELEASE,
            'basis': 'The vltransition proposal corresponds to the Vaulta transition in v3.10.0. '
                     'The test pins deployed bytes. A reproducible build from the tag is not asserted.',
        },
        'scope': 'The historical byte comparison covers eosio only. eosio.token and eosio.msig '
                 'are pinned independently at their current deployments. core.vaulta is a separate '
                 'account outside the transaction retirement test.',
    }
    files['deployment.json'] = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode()
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--source-dir', type=Path, help='Directory of saved public RPC and Hyperion JSON files')
    source.add_argument('--fetch', action='store_true', help='Read public mainnet endpoints instead of saved files')
    parser.add_argument('--output', type=Path, required=True, help='New or byte-identical deployment directory')
    args = parser.parse_args()
    files = prepare(args.source_dir)
    # Preflight the entire set before creating any files. Never overwrite an existing artifact.
    for name, content in files.items():
        path = args.output / name
        if path.exists():
            require(path.is_file() and path.read_bytes() == content, f'Refusing to overwrite {path}')
    for name, content in files.items():
        path = args.output / name
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as stream:
                stream.write(content)
    print(f'Verified {len(PINS)} contracts and deployment {TRANSACTION} in {args.output}')


if __name__ == '__main__':
    main()
