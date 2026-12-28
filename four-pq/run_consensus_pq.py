#!/usr/bin/env python3
"""Exercise four PQ schemes, KeyID authorities, contracts and finality on five independent Spring nodes."""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
from itertools import combinations
import json
import os
from pathlib import Path
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.request


def local_ports(count):
    # Keep listeners out of the VM's ephemeral client port range. A sequence
    # of bind(0) calls can otherwise return a port chosen for a prior node.
    ports = []
    for candidate in random.SystemRandom().sample(range(16000, 32000), count * 10):
        with socket.socket() as sock:
            try:
                sock.bind(('127.0.0.1', candidate))
            except OSError:
                continue
        ports.append(candidate)
        if len(ports) == count:
            return ports
    raise RuntimeError('Not enough free loopback ports for the test chain')


class Proxy:
    """Forward real P2P traffic and retain public vote frames for independent verification."""
    def __init__(self, port, target, label, votes, lock):
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(('127.0.0.1', port))
        self.listener.listen()
        self.listener.settimeout(0.3)
        self.target = target
        self.label = label
        self.closed = threading.Event()
        self.lock = lock
        self.bytes = 0
        self.votes = votes
        self.capture = True
        self.connections = []
        self.thread = threading.Thread(target=self.accept, daemon=True)
        self.thread.start()

    def accept(self):
        while not self.closed.is_set():
            incoming = None
            outgoing = None
            try:
                incoming, _ = self.listener.accept()
                outgoing = socket.create_connection(('127.0.0.1', self.target), timeout=2)
                incoming.settimeout(0.3)
                outgoing.settimeout(0.3)
                self.connections.extend([incoming, outgoing])
                threading.Thread(target=self.relay, args=(incoming, outgoing), daemon=True).start()
                threading.Thread(target=self.relay, args=(outgoing, incoming), daemon=True).start()
            except (OSError, TimeoutError):
                for stream in (incoming, outgoing):
                    if stream is not None:
                        stream.close()
                continue

    def relay(self, source, target):
        pending = bytearray()
        try:
            while not self.closed.is_set():
                try:
                    data = source.recv(65536)
                except socket.timeout:
                    continue
                if not data:
                    break
                target.sendall(data)
                with self.lock:
                    self.bytes += len(data)
                pending.extend(data)
                while len(pending) >= 4:
                    length = int.from_bytes(pending[:4], 'little')
                    if length > 16 * 1024 * 1024:
                        raise ValueError('Unexpected P2P message length')
                    if len(pending) < length + 4:
                        break
                    frame = bytes(pending[4:4 + length])
                    del pending[:4 + length]
                    if self.capture and frame and frame[0] == 9:  # net_message vote_message variant
                        digest = hashlib.sha256(frame).hexdigest()
                        with self.lock:
                            self.votes.setdefault(digest, {'proxy': self.label, 'time': time.time(), 'wire': frame.hex()})
        except (OSError, ValueError):
            pass
        finally:
            for stream in (source, target):
                try:
                    stream.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                stream.close()

    def close(self):
        self.closed.set()
        self.listener.close()
        for stream in self.connections:
            try:
                stream.close()
            except OSError:
                pass
        self.thread.join(timeout=2)


def build_test(helper):
    class ConsensusTest(helper.Test):
        accounts = ['pqa', 'pqb', 'pqc', 'pqd']
        roles = {'MLDSA87': ('finalizer', 1), 'FALCON1024': ('falcon', 2),
                 'MLDSA65': ('mlsmall', 3), 'FALCON512': ('falsmall', 4)}
        clients = {'MLDSA87': ('pqclient', 'sdk', 'mlOwner'),
                   'FALCON1024': ('pqfalcon', 'falconAccount', 'falconOwner'),
                   'MLDSA65': ('pqmlsmall', 'mlSmall', 'mlSmallOwner'),
                   'FALCON512': ('pqfalsmall', 'falSmall', 'falSmallOwner')}

        def __init__(self, args):
            super().__init__(args)
            self.driver = Path(__file__).with_name('driver.mjs')
            self.backup = self.private / 'sdk-keys.json'
            ports = local_ports(15)
            self.urls = [f'http://127.0.0.1:{port}' for port in ports[:5]]
            self.url = self.urls[0]
            self.ports = ports[5:10]
            self.proxy_ports = ports[10:]
            self.wire_votes = {}
            self.wire_lock = threading.Lock()
            self.proxies = [Proxy(self.proxy_ports[i], self.ports[i], str(i), self.wire_votes, self.wire_lock) for i in range(5)]
            self.node_args = {}
            self.nodeos_help = subprocess.check_output(
                [str(args.build / 'programs/nodeos/nodeos'), '--help'], text=True)
            self.signers = {role: {0, 1} for role, _ in self.roles.values()}
            self.sdk_sequence = 0
            self.stage = 'bootstrap'
            self.samples = []
            self.states = {}
            self.blocks = {}
            self.sample_errors = []
            self.sample_lock = threading.Lock()
            self.ready_nodes = set()
            self.sampling_done = threading.Event()
            self.sampler = None
            self.result['framework'] = 'Five real nodeos processes; captured P2P votes; native WharfKit transactions'
            self.result['resource_settings'] = {'min_free_disk_gib': 20, 'chain_state_db_mib_per_node': 128, 'chain_threads': 1, 'vote_threads': 1, 'net_threads': 1, 'http_threads': 1, 'eos_vm_oc': 'none', 'concurrent_builds': False}
            self.result['source'] = {}
            sources = {'spring': args.source, 'wharfkit': args.wharfkit}
            for name, var in [('cdt', 'CDT_SOURCE'), ('system-contracts', 'SYSTEM_CONTRACTS_SOURCE')]:
                if os.environ.get(var):
                    sources[name] = Path(os.environ[var]).expanduser().resolve()
            for name, path in sources.items():
                if (path / '.git').exists():
                    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=path, text=True)
                    self.result['source'][name] = {'commit': revision.strip()}
            if args.contract is not None:
                self.result['pqcheck'] = {
                    name: hashlib.sha256((args.contract / name).read_bytes()).hexdigest()
                    for name in ('pqcheck.wasm', 'pqcheck.abi')
                }
            self.result['script_hashes'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (Path(__file__), self.driver)}
            for script in (Path(__file__), self.driver):
                shutil.copyfile(script, self.run / script.name)
            self.result['topology'] = {'producers': 4, 'finalizers': 4, 'threshold': 3, 'validators': 1, 'connections': 'full mesh through recording TCP proxies'}

        def check(self, label, value, **details):
            # Five-node canonical checks otherwise rewrite several megabytes of
            # signatures for every individual assertion. finish() saves the full run.
            cases = self.result['cases']
            cases.append({'name': label, 'passed': bool(value), **details})
            if not value or len(cases) % 25 == 0:
                self.save('results.json', self.result)
            print(('PASS ' if value else 'FAIL ') + label, flush=True)
            if not value:
                raise AssertionError(label)

        def rpc(self, route, body=None, node=0):
            request = urllib.request.Request(self.urls[node] + '/v1/' + route,
                                            data=json.dumps(body if body is not None else {}).encode(),
                                            headers={'Content-Type': 'application/json'})
            with self.http.open(request, timeout=10) as response:
                return json.load(response)

        def redact(self, text):
            return re.sub(r'PVT_(?:MLDSA87|FALCON1024|MLDSA65|FALCON512)_[1-9A-HJ-NP-Za-km-z]+', '[REDACTED PQ PRIVATE KEY]',
                          super().redact(text))

        def sdk(self, command, expected_error=None, **values):
            payload = {'command': command, 'url': self.url, **values}
            invocation = [self.args.node, str(self.driver), '--wharfkit', str(self.args.wharfkit)]
            completed = subprocess.run(invocation, input=json.dumps(payload), text=True, capture_output=True, timeout=120)
            self.sdk_sequence += 1
            output = self.redact(completed.stdout)
            error = self.redact(completed.stderr)
            self.save(f'sdk-{self.sdk_sequence:04}.json', {'command': invocation, 'operation': command, 'stdin': '[not recorded]',
                                                        'exit_code': completed.returncode, 'stdout': output, 'stderr': error})
            assert output == completed.stdout and error == completed.stderr, 'SDK disclosed a test secret'
            assert output, 'SDK returned no JSON output'
            result = json.loads(output)
            if expected_error is None:
                assert completed.returncode == 0 and result['ok'], result.get('error', error)[-3000:]
            else:
                label, code, *details = expected_error
                # An SDK serialization error or a network outage is not a chain rejection.
                failures = [request for request in result['requests']
                            if request['path'].endswith('/send_transaction2') and request.get('exception')]
                self.check(label, completed.returncode != 0 and not result['ok']
                           and any(req['exception'].get('code') == code
                                   and all(detail in json.dumps(req['exception']) for detail in details)
                                   and (req.get('receipt') or {}).get('status') != 'executed' for req in failures),
                           expected_code=code, expected_details=details, observed_errors=[req['exception'] for req in failures])
            return result

        def expect_rejection(self, response, label, expected_error):
            try:
                result = json.loads(response.stdout)
            except json.JSONDecodeError:
                result = {}
            error = result.get('error') or result.get('processed', {}).get('except')
            diagnostic = self.redact(response.stderr + '\n' + response.stdout)
            if isinstance(error, dict):
                for entry in error.get('stack', []):
                    message = entry.get('format', '')
                    for key, value in entry.get('data', {}).items():
                        message = message.replace('${' + key + '}', str(value))
                    diagnostic += '\n' + self.redact(message)
            printed_code = re.search(r'Error (\d+):', diagnostic)
            code = error.get('code') if isinstance(error, dict) else int(printed_code.group(1)) if printed_code else None
            expected_code, expected_name, expected_message = expected_error
            rejected = response.returncode != 0 or bool(error)
            name_matches = not isinstance(error, dict) or error.get('name') == expected_name
            self.check(label, rejected and code == expected_code and name_matches and expected_message in diagnostic,
                       expected_error={'code': expected_code, 'name': expected_name, 'message': expected_message},
                       observed_error={'code': code, 'detail': diagnostic[-2000:]})

        def action(self, name, data, actor='eosio', success=True, expected_error=None):
            response = self.cli(['push', 'action', 'eosio', name, json.dumps(data), '-p', actor + '@active', '-j', '--expiration', '120'], success=False)
            try:
                result = json.loads(response.stdout)
            except json.JSONDecodeError:
                result = {}
            accepted = response.returncode == 0 and result.get('processed', {}).get('receipt', {}).get('status') == 'executed' and not result.get('processed', {}).get('except')
            if success:
                assert accepted, self.redact(response.stderr + response.stdout)[-2000:]
            else:
                assert expected_error, 'Negative actions require an explicit chain error'
                self.expect_rejection(response, name + ' rejected as expected', expected_error)
            return result

        def sdk_action(self, name, data, actor='eosio', key='bootstrap', wait=True):
            result = self.sdk('transact', backup=str(self.backup), key=key, chainId=self.chain_id,
                              permissionLevel=actor + '@active', args={'action': {'account': 'eosio', 'name': name,
                              'authorization': [{'actor': actor, 'permission': 'active'}], 'data': data}})
            response = result['response']
            self.check('WharfKit ' + name + ' executes', response['processed']['receipt']['status'] == 'executed' and not response['processed'].get('except'))
            record = {'stage': self.stage, 'action': name, 'actor': actor, 'id': response['transaction_id'],
                      'reported_block_num': response['processed']['block_num'], 'signatures': result['signatures']}
            self.result.setdefault('governance_transactions', []).append(record)
            if wait:
                self.verify_canonical_transaction(record)
            return record

        def prepare_bios(self):
            contracts = self.args.source / 'libraries/testing/contracts'
            self.bootstrap_bios = contracts / 'old_versions/v1.7.0-develop-preactivate_feature/eosio.bios'
            self.baseline_bios = contracts / 'old_versions/pq-migration/eosio.bios'
            self.pq_bios = contracts / 'eosio.bios'
            build = getattr(self.args, 'contracts_build', None)
            if build is None:
                return

            directory = build.resolve() / 'contracts/eosio.bios'
            self.result['contracts_build'] = str(build.resolve())

            def stage(name, stem):
                # cleos set contract infers both filenames from the directory name.
                target = self.run / name / 'eosio.bios'
                target.mkdir(parents=True)
                for ext in ('.wasm', '.abi'):
                    shutil.copyfile(directory / (stem + ext), target / ('eosio.bios' + ext))
                return target

            self.baseline_bios = stage('baseline', 'eosio.bios')
            if not getattr(self.args, 'baseline_only', False):
                self.pq_bios = stage('pq', 'eosio.bios.pq')

        def deploy_contract(self, path, actor='eosio'):
            artifacts = [] if actor == 'eosio' else ['pqcheck.wasm', 'pqcheck.abi']
            response = self.cli(['set', 'contract', actor, path, *artifacts, '-p', actor + '@active', '-j'])
            result = json.loads(response.stdout)
            assert result['processed']['receipt']['status'] == 'executed' and not result['processed'].get('except')
            record = {'label': 'Contract deployment ' + actor + ' ' + str(path), 'id': result['transaction_id'],
                      'reported_block_num': result['processed']['block_num']}
            self.result.setdefault('deployment_transactions', []).append(record)
            self.verify_canonical_transaction(record)
            if actor == 'eosio' and getattr(self.args, 'contracts_build', None) is not None:
                # The JSON ABI supplied to cleos and the packed ABI on chain have different hashes.
                raw = self.rpc('chain/get_raw_abi', {'account_name': actor})
                record['wasm_sha256'] = hashlib.sha256((path / 'eosio.bios.wasm').read_bytes()).hexdigest()
                record['abi_sha256'] = hashlib.sha256((path / 'eosio.bios.abi').read_bytes()).hexdigest()
                record['packed_abi_sha256'] = raw['abi_hash']
                self.check(record['label'] + ': installed WASM matches the selected artifact',
                           raw['code_hash'] == record['wasm_sha256'])

        def node_config(self, index):
            config = self.private / f'node-{index}-config'
            config.mkdir(exist_ok=True)
            lines = []
            if index < 4:
                account = self.accounts[index]
                key = account + '_legacy_producer'
                lines.append(f'signature-provider = {self.public[key]}=KEY:{self.keys[key]}')
                if index == 0:
                    lines.append(f'signature-provider = {self.public["bootstrap"]}=KEY:{self.keys["bootstrap"]}')
                lines.append(f'finalizer-key = {self.bls[index]["public"]}=KEY:{self.bls[index]["private"]}')
                for role, enabled in self.signers.items():
                    if index in enabled:
                        key = account + '_' + role
                        lines.append(f'finalizer-key = {self.public[key]}=KEY:{self.keys[key]}')
            (config / 'config.ini').write_text('\n'.join(lines) + '\n')
            return config

        def start_node(self, index, extra=(), genesis=False, data_dir=None):
            self.sequence += 1
            config = self.node_config(index)
            data = data_dir or self.run / f'node-{index}-data'
            arguments = ['--config-dir', str(config), '--data-dir', str(data),
                         '--http-server-address', self.urls[index].removeprefix('http://'),
                         '--p2p-listen-endpoint', '127.0.0.1:' + str(self.ports[index]),
                         '--p2p-server-address', '127.0.0.1:' + str(self.proxy_ports[index]),
                         '--plugin', 'eosio::chain_api_plugin', '--plugin', 'eosio::producer_api_plugin',
                         '--plugin', 'eosio::net_api_plugin', '--wasm-runtime', 'eos-vm',
                         '--resource-monitor-space-absolute-gb', '20',
                         '--chain-state-db-size-mb', '128', '--chain-state-db-guard-size-mb', '16',
                         '--chain-threads', '1', '--vote-threads', '1', '--net-threads', '1', '--http-threads', '1',
                         '--http-max-response-time-ms', '1000', '--verbose-http-errors', '--validation-mode', 'full', '--force-all-checks',
                         '--max-clients', '20', '--p2p-max-nodes-per-host', '20',
                         '--production-pause-vote-timeout-ms', '0', '--max-reversible-blocks', '0']
            if '--eos-vm-oc-enable' in self.nodeos_help:
                arguments.extend(['--eos-vm-oc-enable', 'none'])
            if genesis:
                arguments.extend(['--genesis-json', str(self.run / 'genesis.json')])
            for other in range(index):
                arguments.extend(['--p2p-peer-address', '127.0.0.1:' + str(self.proxy_ports[other])])
            if index < 4:
                arguments.extend(['--producer-name', self.accounts[index], '--enable-stale-production'])
                if index == 0:
                    arguments.extend(['--producer-name', 'eosio'])
            arguments.extend(extra)
            self.start(f'node-{index}', arguments, binary=self.args.build / 'programs/nodeos/nodeos')
            self.wait(lambda: self.rpc('chain/get_info', node=index)['head_block_num'] > 0, timeout=100)

            with self.sample_lock:
                self.ready_nodes.add(f'node-{index}')

        def stop(self, name):
            # Finish an in-flight sample before shutting down a node for a planned restart.
            with self.sample_lock:
                self.ready_nodes.discard(name)
            super().stop(name)

        def restart_signer(self, index, role, enabled):
            self.stop(f'node-{index}')
            if enabled:
                self.signers[role].add(index)
            else:
                self.signers[role].discard(index)
            self.start_node(index)
            self.wait(lambda: self.rpc('chain/get_info', node=index)['head_block_num']
                      >= self.rpc('chain/get_info')['head_block_num'] - 1, timeout=90)

        def sample(self):
            while not self.sampling_done.is_set():
                for index in range(5):
                    with self.sample_lock:
                        if f'node-{index}' not in self.ready_nodes:
                            continue
                        try:
                            state = self.rpc('chain/get_finalizer_info', node=index)
                            block_id = state.get('block_id')
                            if block_id and block_id not in self.states:
                                block = self.rpc('chain/get_raw_block', {'block_num_or_id': block_id}, node=index)
                                block['id'] = block_id
                                block['block_num'] = state['block_num']
                                self.states[block_id] = state
                                self.blocks[block_id] = block
                            if index == 0:
                                info = self.rpc('chain/get_info')
                                self.samples.append({'time': time.time(), 'stage': self.stage, 'head': info['head_block_num'],
                                                     'lib': info['last_irreversible_block_num'], 'id': block_id,
                                                     'network_bytes': sum(proxy.bytes for proxy in self.proxies)})
                        except Exception as error:
                            if len(self.sample_errors) < 30:
                                self.sample_errors.append(f'node-{index} ' + type(error).__name__ + ': ' + str(error))
                self.sampling_done.wait(0.12)

        def wait_lib(self, node=0, advance=4, timeout=100):
            initial = self.rpc('chain/get_info', node=node)['last_irreversible_block_num']
            self.wait(lambda: self.rpc('chain/get_info', node=node)['last_irreversible_block_num'] >= initial + advance, timeout=timeout)

        def finalized_checkpoint(self):
            block_num = self.rpc('chain/get_info')['last_irreversible_block_num']
            block = self.rpc('chain/get_block', {'block_num_or_id': str(block_num)})
            return {'block_num': block_num, 'block_id': block['id']}

        def verify_recovery(self, label, checkpoint, node=4):
            self.wait(lambda: self.rpc('chain/get_info', node=node)['last_irreversible_block_num'] >= checkpoint['block_num'], timeout=180)
            block = self.rpc('chain/get_block', {'block_num_or_id': str(checkpoint['block_num'])}, node=node)
            self.check(label + ': reaches the recorded PQ checkpoint', block['id'] == checkpoint['block_id'], **checkpoint)
            live_lib = self.rpc('chain/get_info')['last_irreversible_block_num']
            self.wait(lambda: self.rpc('chain/get_info', node=node)['last_irreversible_block_num'] >= live_lib + 6, timeout=180)
            self.check(label + ': advances beyond the live chain checkpoint', True, live_lib=live_lib,
                       recovered_lib=self.rpc('chain/get_info', node=node)['last_irreversible_block_num'])

        def verify_canonical_transaction(self, record, nodes=(0,)):
            label = record.get('label', 'WharfKit ' + record.get('action', 'transaction'))
            def find_receipt(block):
                return next((item for item in block['transactions']
                             if (item['trx'].get('id') if isinstance(item['trx'], dict) else item['trx']) == record['id']), None)

            if not record.get('canonical_block_id'):
                next_block_num = record['reported_block_num']
                deadline = time.monotonic() + 120
                def find_irreversible_block():
                    nonlocal next_block_num
                    lib = self.rpc('chain/get_info')['last_irreversible_block_num']
                    while next_block_num <= lib:
                        assert time.monotonic() < deadline, 'Timed out locating canonical transaction ' + record['id']
                        block = self.rpc('chain/get_block', {'block_num_or_id': str(next_block_num)})
                        next_block_num += 1
                        if find_receipt(block) is not None:
                            return block
                    return None

                # A submission response can report a speculative block height.
                block = self.wait(find_irreversible_block, timeout=120)
                receipt = find_receipt(block)
                record['block_num'] = block['block_num']
                record['canonical_block_id'] = block['id']
                record['canonical_signatures'] = receipt['trx'].get('signatures') if isinstance(receipt['trx'], dict) else None
            block_ids = []
            for node in nodes:
                self.wait(lambda: self.rpc('chain/get_info', node=node)['last_irreversible_block_num'] >= record['block_num'], timeout=120)
                block = self.rpc('chain/get_block', {'block_num_or_id': str(record['block_num'])}, node=node)
                receipt = find_receipt(block)
                self.check(label + ': canonical transaction on node ' + str(node),
                           block['id'] == record['canonical_block_id'] and receipt is not None and receipt['status'] == 'executed',
                           transaction_id=record['id'], block_num=record['block_num'], block_id=block['id'])
                if record.get('signatures'):
                    self.check(label + ': canonical signatures on node ' + str(node),
                               isinstance(receipt['trx'], dict) and receipt['trx'].get('signatures') == record['signatures'])
                block_ids.append(block['id'])
            self.check(label + ': canonical block agreement', len(set(block_ids)) == 1)
            record['canonical_block_id'] = block_ids[0]
            record['canonical_nodes'] = list(nodes)

        def settle(self, seconds):
            deadline = time.monotonic() + seconds
            self.wait(lambda: time.monotonic() >= deadline, timeout=seconds + 5)

        @staticmethod
        def authority(public_key):
            return {'threshold': 1, 'keys': [{'key': public_key, 'weight': 1}], 'accounts': [], 'waits': []}

        @staticmethod
        def operation(contract, name, actor, data, authorization='active'):
            return {'action': {'account': contract, 'name': name,
                               'authorization': [{'actor': actor, 'permission': authorization}], 'data': data}}

        def permission_action(self, actor, permission, public_key, authorization='active'):
            return self.operation('eosio', 'updateauth', actor,
                                  {'account': actor, 'permission': permission, 'parent': 'active',
                                   'auth': self.authority(public_key)}, authorization)

        def transact(self, key, action, **kwargs):
            auth = action['action']['authorization'][0]
            return self.sdk('transact', privateKey=self.keys[key], chainId=self.chain_id, args=action,
                            permissionLevel=auth['actor'] + '@' + auth['permission'], **kwargs)

        def register_client(self, algorithm, expected_error=None):
            account, active, owner = self.clients[algorithm]
            action = self.operation('eosio', 'newaccount', 'eosio', {
                'creator': 'eosio', 'name': account,
                'owner': self.authority(self.public[owner]), 'active': self.authority(self.public[active])})
            result = self.transact('bootstrap', action, expected_error=expected_error)
            if expected_error:
                return
            response = result['response']
            self.check('WharfKit registers ' + algorithm + ' account',
                       response['processed']['receipt']['status'] == 'executed'
                       and response['transaction_id'] == result['transactionId'])
            record = {'label': 'WharfKit account registration ' + account, 'algorithm': algorithm,
                      'id': response['transaction_id'], 'reported_block_num': response['processed']['block_num'],
                      'signatures': result['signatures']}
            self.result.setdefault('setup_transactions', []).append(record)
            self.verify_canonical_transaction(record)
            state = self.sdk('account', account=account)['account']
            permissions = {p['perm_name']: p['required_auth'] for p in state['permissions']}
            for name, role in [('owner', owner), ('active', active)]:
                auth = permissions[name]
                self.check(account + '@' + name + ' holds the expected ' + algorithm + ' KeyID',
                           int(auth['threshold']) == 1 and len(auth['keys']) == 1
                           and auth['keys'][0]['key'] == self.key_ids[role] and int(auth['keys'][0]['weight']) == 1
                           and not auth['accounts'] and not auth['waits'])

        def record_signed(self, category, label, algorithm, key, signed, wait=True):
            response = signed['response']
            self.check(label + ': one ' + algorithm + ' signature and expected key',
                       len(signed['signatures']) == 1 and signed['signatures'][0].startswith('SIG_' + algorithm + '_')
                       and signed['publicKey'] == self.public[key])
            self.check(label + ': executed with matching transaction ID',
                       response['processed']['receipt']['status'] == 'executed' and not response['processed'].get('except')
                       and response['transaction_id'] == signed['transactionId'])
            record = {'stage': self.stage, 'label': label, 'algorithm': algorithm, 'key_role': key,
                      'public_key': signed['publicKey'], 'digest': signed['digest'], 'transaction': signed['transaction'],
                      'id': response['transaction_id'], 'reported_block_num': response['processed']['block_num'],
                      'signatures': signed['signatures']}
            self.result.setdefault(category, []).append(record)
            if wait:
                self.verify_canonical_transaction(record)
            return record

        def sdk_transaction(self, label, permission, wait=True):
            records = []
            for algorithm, (account, active, _) in self.clients.items():
                action = self.permission_action(account, permission, self.public[active])
                result = self.transact(active, action)
                record = self.record_signed('transactions', label + ' ' + algorithm, algorithm, active, result, wait)
                records.append(record)

                def updated():
                    info = self.rpc('chain/get_account', {'account_name': account})
                    return any(p['perm_name'] == permission
                               and p['required_auth']['keys'][0]['key'] == self.key_ids[active] for p in info['permissions'])

                self.wait(updated, timeout=30)
                self.check(label + ': ' + account + '@' + permission + ' has the signed authority', True)
            return records

        def test_key_ids(self):
            invalid = 'Key ID must already belong to this permission'
            for algorithm, (account, active, owner) in self.clients.items():
                label = algorithm + ' KeyID'
                new_account = self.operation('eosio', 'newaccount', 'eosio', {
                    'creator': 'eosio', 'name': 'idtrial', 'owner': self.authority(self.key_ids[owner]),
                    'active': self.authority(self.public[active])})
                self.transact('bootstrap', new_account,
                              expected_error=(label + ' rejected on newaccount', 3050000, invalid))
                self.transact(active, self.permission_action(account, 'onlyid', self.key_ids[active]),
                              expected_error=(label + ' rejected on a new permission', 3050000, invalid))
                self.transact(active, self.permission_action(account, 'before', self.key_ids[owner]),
                              expected_error=(label + ' cannot move between permissions', 3050000, invalid))

                # Full keys precede ID variants in ABI order. Only normalization
                # makes these two distinct entries the same authority member.
                duplicate = self.permission_action(account, 'before', self.public[active])
                duplicate['action']['data']['auth']['keys'].append({'key': self.key_ids[active], 'weight': 1})
                self.transact(active, duplicate,
                              expected_error=(label + ' cannot duplicate a full key', 3050000,
                                              'Duplicate authority key'))

                # Submit the actual typed get_account result with an updated weight.
                info = self.sdk('account', account=account)['account']
                auth = next(p['required_auth'] for p in info['permissions'] if p['perm_name'] == 'before')
                self.check(label + ' RPC returns the reference after rejected updates',
                           auth == self.authority(self.key_ids[active]))
                auth['threshold'] = auth['keys'][0]['weight'] = 2
                action = self.permission_action(account, 'before', self.key_ids[active])
                action['action']['data']['auth'] = auth
                signed = self.transact(active, action)
                record = self.record_signed('key_id_transactions', label + ' retained on updateauth',
                                            algorithm, active, signed)
                record['retained_id'] = self.key_ids[active]

                # get_required_keys must select the underlying full key from a
                # nontrivial candidate set. An ID alone is never a signing key.
                other = self.accounts[0] + '_' + self.roles[algorithm][0]
                child = self.permission_action(account, 'idchild', self.public[active], authorization='before')
                child['action']['data']['parent'] = 'before'
                prepared = self.transact(active, child, broadcast=False)
                request = {'transaction': prepared['transaction'],
                           'available_keys': [self.public[other], self.public[active]]}
                keys = self.rpc('chain/get_required_keys', request)['required_keys']
                self.check(label + ' get_required_keys resolves the retained reference to a full key',
                           keys == [self.public[active]])
                try:
                    self.rpc('chain/get_required_keys', dict(request, available_keys=[self.key_ids[active]]))
                except urllib.error.HTTPError as error:
                    failure = json.load(error)['error']
                    self.check(label + ' rejected as an available signing key',
                               failure['code'] == 3090000 and failure['name'] == 'authorization_exception',
                               observed_code=failure['code'])
                    self.result.setdefault('required_keys', {})[algorithm] = {
                        'request': request, 'required_keys': keys, 'rejected_id': self.key_ids[active],
                        'error': {'code': failure['code'], 'name': failure['name']}}
                else:
                    raise AssertionError(label + ' unexpectedly satisfied get_required_keys')
            self.verify_key_ids('after updateauth', 0)

        def verify_key_ids(self, stage, node):
            snapshot = {}
            for algorithm, (account, active, owner) in self.clients.items():
                info = self.rpc('chain/get_account', {'account_name': account}, node=node)
                permissions = {p['perm_name']: p['required_auth'] for p in info['permissions']}
                retained = self.authority(self.key_ids[active])
                retained['threshold'] = retained['keys'][0]['weight'] = 2
                self.check(f'{stage}: {account} authority references on node {node}',
                           permissions['active'] == self.authority(self.key_ids[active])
                           and permissions['owner'] == self.authority(self.key_ids[owner])
                           and permissions['before'] == retained
                           and not {'onlyid', 'unauthorized'}.intersection(permissions))
                snapshot[account] = {name: permissions[name] for name in ('active', 'owner', 'before')}
            self.result.setdefault('authority_snapshots', []).append({
                'stage': stage, 'node': node, 'accounts': snapshot})

        def native_signatures(self):
            # Both directions cross the SDK/native boundary. One key starts in
            # WharfKit and is imported by keosd, the other starts in cleos.
            for algorithm, (account, active, owner) in self.clients.items():
                self.native_client_signatures(algorithm, account, active, owner)

        def native_client_signatures(self, algorithm, account, active, owner):
            for role, permission, signer in [('active', 'walletproof', active), ('owner', 'cliproof', owner)]:
                action = self.permission_action(account, permission, self.public[active], authorization=role)
                prepared = self.transact(signer, action, broadcast=False)
                if role == 'active':
                    signing_key = {'public': self.public[signer]}
                    label = 'keosd signs with the imported WharfKit active key'
                else:
                    signing_key = {'secret': self.keys[signer]}
                    label = 'cleos signs with the native owner key read from stdin'
                path, signed = self.signed_file(prepared['transaction'], suffix=algorithm + '-' + permission, **signing_key)
                label = algorithm + ' ' + label
                self.check(label + ': independent randomized signature',
                           len(signed['signatures']) == 1 and signed['signatures'] != prepared['signatures'])
                response = self.cli_json(['push', 'transaction', path, '--skip-sign', '-j'])
                self.record_signed('native_transactions', label, algorithm, signer,
                                   dict(prepared, signatures=signed['signatures'], response=response))

        def test_intrinsics(self, records):
            # Reuse the digest and signature from an actual irreversible transaction.
            for record in records:
                algorithm = record['algorithm']
                account, active, owner = self.clients[algorithm]
                data = {'digest': record['digest'], 'sig': record['signatures'][0], 'key': self.public[active]}
                result = self.transact(active, self.operation('pqcheck', 'verify', account, data))
                self.record_signed('intrinsic_transactions', 'CDT recover_key and assert_recover_key ' + algorithm,
                                   algorithm, active, result)
                wrong = dict(data, key=self.public[owner])
                self.transact(active, self.operation('pqcheck', 'assertkey', account, wrong),
                              expected_error=(algorithm + ' assert_recover_key rejects the wrong public key', 3230001))
                reference = dict(data, key=self.key_ids[active])
                self.transact(active, self.operation('pqcheck', 'assertkey', account, reference),
                              expected_error=(algorithm + ' assert_recover_key rejects an authority ID', 3010015))

        def test_accounts(self):
            self.activate('WEBAUTHN_KEY')
            # Deployment uses the new authority. Wait for the canonical creation receipt first.
            created = self.cli_json(['create', 'account', 'eosio', 'pqcheck', self.public['bootstrap'],
                                     '-p', 'eosio@active', '-j'])
            record = {'label': 'Create the pqcheck contract account', 'id': created['transaction_id'],
                      'reported_block_num': created['processed']['block_num']}
            self.result.setdefault('setup_transactions', []).append(record)
            self.verify_canonical_transaction(record)
            self.deploy_contract(self.args.contract, actor='pqcheck')

            # Each feature is tested immediately before its place in the activation order.
            for algorithm, (account, active, _) in self.clients.items():
                feature = algorithm + '_AUTH'
                self.register_client(algorithm, ('Authority is gated before ' + feature, 3010015))
                blocked = self.permission_action('eosio', 'premature', self.public['bootstrap'])
                self.transact(active, blocked, expected_error=('Transaction is gated before ' + feature, 3010016))
                proof = self.sdk('sign-digest', privateKey=self.keys[active], digest=self.chain_id)
                data = {name: proof[name] for name in ('digest', 'sig', 'key')}
                for name in ('verify', 'assertkey'):
                    self.transact('bootstrap', self.operation('pqcheck', name, 'eosio', data),
                                  expected_error=(name + ' is gated before ' + feature, 3010016))

                self.activate(feature)
                self.register_client(algorithm)
                unrelated = self.accounts[0] + '_' + self.roles[algorithm][0]
                blocked = self.permission_action(account, 'unauthorized', self.public[active])
                self.transact(unrelated, blocked,
                              expected_error=(algorithm + ' signature cannot authorize an unrelated account', 3090003))
                info = self.rpc('chain/get_account', {'account_name': account})
                self.check('No unauthorized permission for ' + account,
                           not any(p['perm_name'] == 'unauthorized' for p in info['permissions']))

            records = self.sdk_transaction('WharfKit transaction before migration', 'before')
            self.test_key_ids()
            self.test_intrinsics(records)
            self.native_signatures()
            activated = self.rpc('chain/get_activated_protocol_features', {'limit': 100})['activated_protocol_features']
            pq = self.result['pq_feature_digests']
            active = {item['feature_digest'] for item in activated}
            self.check('All four transaction schemes work before any PQ finality feature is activated',
                       {name for name, digest in pq.items() if digest in active} == {name + '_AUTH' for name in self.roles}
                       and self.matches(self.rpc('chain/get_finalizer_info')['active_finalizer_policy'], 'BLS'))

        def activate(self, codename):
            digest = self.features[codename]['feature_digest']
            active = {item['feature_digest'] for item in self.rpc('chain/get_activated_protocol_features', {'limit': 100})['activated_protocol_features']}
            if digest in active:
                return
            for dependency in self.features[codename]['dependencies']:
                dependency_name = self.feature_names[dependency]
                self.activate(dependency_name)
            self.action('activate', {'feature_digest': digest})
            self.wait(lambda: any(item['feature_digest'] == digest for item in self.rpc('chain/get_activated_protocol_features', {'limit': 100})['activated_protocol_features']))

        def policy(self, key_id=1, weights=None, threshold=3):
            weights = weights or [1, 1, 1, 1]
            return {'threshold': threshold, 'finalizers': [{'account': account, 'key_id': key_id, 'weight': weights[i]} for i, account in enumerate(self.accounts)]}

        def baseline(self):
            self.prepare_bios()
            generated = self.sdk('generate-consensus', backup=str(self.backup), accounts=self.accounts,
                                 clients=self.clients, roles=self.roles)
            self.public = generated['publicKeys']
            self.keys = json.loads(self.backup.read_text())
            self.secrets.extend(self.keys.values())
            account_keys = {}
            for algorithm, (_, active, owner) in self.clients.items():
                self.keys[owner], self.public[owner] = self.generate(algorithm)
                derived = self.sdk('derive', privateKey=self.keys[owner])
                self.check('WharfKit derives the cleos-generated ' + algorithm + ' owner key',
                           derived['publicKey'] == self.public[owner])
                account_keys.update({active: self.public[active], owner: self.public[owner]})
            self.key_ids = self.sdk('key-ids', publicKeys=account_keys)['keyIds']
            self.check('Distinct account KeyIDs match independent hashes, text checksums and ABI tags',
                       len(set(self.key_ids.values())) == len(account_keys) == 8)
            self.result['key_ids'] = self.key_ids
            self.result['clients'] = self.clients
            self.save('public-keys.json', self.public)
            self.check('Every account, producer and finalizer role has an independent key', len(set(self.public.values())) == len(self.public))
            self.bls = []
            utility = self.args.build / 'programs/spring-util/spring-util'
            for _ in self.accounts:
                completed = subprocess.run([str(utility), 'bls', 'create', 'key', '--to-console'], capture_output=True, text=True, check=True)
                key = {'private': re.search(r'Private key: (\S+)', completed.stdout).group(1),
                       'public': re.search(r'Public key: (\S+)', completed.stdout).group(1),
                       'pop': re.search(r'Proof of Possession: (\S+)', completed.stdout).group(1)}
                self.secrets.append(key['private'])
                self.bls.append(key)
            self.save('bls-public-keys.json', [{k: v for k, v in item.items() if k != 'private'} for item in self.bls])
            (self.run / 'genesis.json').write_text(json.dumps({'initial_timestamp': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S'), 'initial_key': self.public['bootstrap']}))
            self.start_wallet()
            password_file = self.private / 'wallet-password'
            self.cli(['wallet', 'create', '-n', 'pq', '--file', password_file])
            self.password = password_file.read_text().strip()
            self.secrets.append(self.password)
            for key in ['bootstrap'] + [a + '_account' for a in self.accounts]:
                self.import_key(self.keys[key])
            for algorithm, (_, active, _) in self.clients.items():
                self.import_key(self.keys[active])
                self.check('keosd imports the WharfKit ' + algorithm + ' active key',
                           self.public[active] in self.cli_json(['wallet', 'keys']))
            for i in range(5):
                self.start_node(i, genesis=True)
            self.chain_id = self.rpc('chain/get_info')['chain_id']
            self.result['chain_id'] = self.chain_id
            self.sampler = threading.Thread(target=self.sample, daemon=True)
            self.sampler.start()
            features = self.rpc('producer/get_supported_protocol_features', {'exclude_disabled': False, 'exclude_unactivatable': False})
            self.save('protocol-features.json', features)
            self.features = {item['value']: feature for feature in features for item in feature['specification'] if item['name'] == 'builtin_feature_codename'}
            self.feature_names = {feature['feature_digest']: name for name, feature in self.features.items()}
            pq_features = [name + suffix for name in self.roles for suffix in ('_AUTH', '_FINALITY')]
            pq_features.append('MLDSA87_BLOCK_SIGNATURES')
            self.check('Supported-feature RPC includes all PQ features and their dependencies',
                       all(name in self.features for name in pq_features)
                       and all(dependency in self.feature_names for feature in features for dependency in feature['dependencies'])
                       and len(self.feature_names) == len(features))
            self.result['pq_feature_digests'] = {name: self.features[name]['feature_digest'] for name in pq_features}
            predecessor = 'WEBAUTHN_KEY'
            for algorithm in self.roles:
                current = algorithm + '_AUTH'
                self.check(current + ' depends on ' + predecessor,
                           self.features[predecessor]['feature_digest'] in self.features[current]['dependencies'])
                predecessor = current
            self.rpc('producer/schedule_protocol_feature_activations', {'protocol_features_to_activate': [self.features['PREACTIVATE_FEATURE']['feature_digest']]})
            self.wait_lib(advance=2)
            self.deploy_contract(self.bootstrap_bios)
            self.activate('SAVANNA')
            self.deploy_contract(self.baseline_bios)
            for account in self.accounts:
                self.cli(['create', 'account', 'eosio', account, self.public[account + '_account'], '-p', 'eosio@active', '-j'])
            self.bootstrap_committee()
            self.wait(lambda: self.rpc('chain/get_finalizer_info').get('active_finalizer_policy') and
                      self.rpc('chain/get_block', {'block_num_or_id': str(self.rpc('chain/get_info')['head_block_num'])})['schedule_version'] == 1 << 31, timeout=180)
            self.stage = 'bls'
            self.wait_lib(advance=8)
            info = self.rpc('chain/get_finalizer_info')
            self.check('BLS Savanna baseline has four finalizers and threshold three', len(info['active_finalizer_policy']['finalizers']) == 4 and int(info['active_finalizer_policy']['threshold']) == 3)
            activated = self.rpc('chain/get_activated_protocol_features', {'limit': 100})['activated_protocol_features']
            self.check('Fresh BLS chain has no PQ features active',
                       not set(self.result['pq_feature_digests'].values()).intersection(item['feature_digest'] for item in activated))
            self.test_accounts()

        def bootstrap_committee(self):
            schedule = [{'producer_name': account, 'authority': ['block_signing_authority_v0', {'threshold': 1, 'keys': [{'key': self.public[account + '_legacy_producer'], 'weight': 1}]}]} for account in self.accounts]
            self.action('setprods', {'schedule': schedule})
            self.wait(lambda: self.rpc('chain/get_info')['head_block_producer'] in self.accounts, timeout=120)
            policy = {'threshold': 3, 'finalizers': [{'description': a, 'weight': 1, 'public_key': self.bls[i]['public'], 'pop': self.bls[i]['pop']} for i, a in enumerate(self.accounts)]}
            self.action('setfinalizer', {'finalizer_policy': policy})

        def register(self, algorithm):
            role, key_id = self.roles[algorithm]
            self.stage = 'register-' + algorithm
            for account in self.accounts:
                def proof(chain_id):
                    return self.sdk('pop', backup=str(self.backup), key=account + '_' + role,
                                    chainId=chain_id, account=account)

                pop = proof(self.chain_id)
                body = {'account': account, 'key_id': key_id, 'public_key': pop['public_key'], 'proof': pop['proof']}
                if account == self.accounts[0]:
                    bad_pop = (3050003, 'eosio_assert_message_exception', 'proof of possession failed')
                    wrong_chain = ('0' if self.chain_id[0] != '0' else '1') + self.chain_id[1:]
                    self.action('regpqkey', dict(body, proof=proof(wrong_chain)['proof']), actor=account,
                                success=False, expected_error=bad_pop)
                    self.action('regpqkey', dict(body, account=self.accounts[1]), actor=self.accounts[1],
                                success=False, expected_error=bad_pop)
                    name = algorithm.replace('FALCON', 'Falcon-').replace('MLDSA', 'ML-DSA-')
                    self.action('regpqkey', dict(body, proof=body['proof'][:-2]), actor=account, success=False,
                                expected_error=(3050003, 'eosio_assert_message_exception',
                                                'invalid ' + name + ' proof length'))
                    if algorithm.startswith('FALCON'):
                        # The last padding byte must be zero, or the signature must fail to verify.
                        corrupted = body['proof'][:-2] + f"{int(body['proof'][-2:], 16) ^ 1:02x}"
                        self.action('regpqkey', dict(body, proof=corrupted), actor=account,
                                    success=False, expected_error=bad_pop)
                self.sdk_action('regpqkey', body, actor=account, key=account + '_account')

        def policy_keys(self, algorithm):
            if algorithm == 'BLS':
                return [key['public'] for key in self.bls]
            role, _ = self.roles[algorithm]
            return [self.public[account + '_' + role] for account in self.accounts]

        def matches(self, policy, algorithm):
            return (policy and int(policy['threshold']) == 3
                    and [member['public_key'] for member in policy['finalizers']] == self.policy_keys(algorithm)
                    and all(int(member['weight']) == 1 for member in policy['finalizers']))

        def transition(self, old, new, permission):
            role, key_id = self.roles[new]
            before = self.rpc('chain/get_finalizer_info')['active_finalizer_policy']
            label = f'{old} -> {new}'
            self.check(label + ': starts from the expected policy', self.matches(before, old))
            assert self.signers[role] == {0, 1}
            self.stage = old + '-' + new + '-pending'
            governance = self.sdk_action('setpqfin', self.policy(key_id), wait=False)

            def pending():
                info = self.rpc('chain/get_finalizer_info')
                return info if info.get('pending_finalizer_policy') else None

            state = self.wait(pending, timeout=120)
            typed = self.sdk('consensus-info', blockId=state['block_id'])['info']
            self.check(label + ': WharfKit returns two independent homogeneous policies',
                       typed['block_id'] == state['block_id'] and self.matches(typed['active_finalizer_policy'], old)
                       and self.matches(typed['pending_finalizer_policy'], new))
            generation = state['pending_finalizer_policy']['generation']
            self.check(label + ': proposed generation follows active generation', generation > before['generation'])
            self.settle(4)
            stalled = self.rpc('chain/get_info')
            self.settle(5)
            current = self.rpc('chain/get_info')
            self.check(label + ': two pending signers cannot finalize despite a working active quorum',
                       current['last_irreversible_block_num'] == stalled['last_irreversible_block_num']
                       and current['head_block_num'] > stalled['head_block_num'])
            during = self.sdk_transaction('WharfKit during ' + label, permission + 'pend', wait=False)
            self.restart_signer(2, role, True)

            def activated(node):
                info = self.rpc('chain/get_finalizer_info', node=node)
                return (not info.get('pending_finalizer_policy')
                        and info['active_finalizer_policy']['generation'] == generation
                        and self.matches(info['active_finalizer_policy'], new))

            self.wait(lambda: activated(0), timeout=150)
            self.stage = permission
            self.wait_lib(advance=6)
            self.restart_signer(3, role, True)
            self.wait(lambda: all(activated(i) for i in range(5)), timeout=120)
            self.verify_canonical_transaction(governance)
            for transaction in during:
                self.verify_canonical_transaction(transaction)
            self.sdk_transaction('WharfKit after ' + label, permission)
            settled = self.rpc('chain/get_info')
            self.check(label + ': finality resumes on all nodes after the third signer joins',
                       settled['last_irreversible_block_num'] > current['last_irreversible_block_num'])
            self.result.setdefault('transitions', []).append({
                'from': old, 'to': new, 'active_generation': before['generation'], 'new_generation': generation,
                'pending_block': state['block_num'], 'pending_block_id': state['block_id'],
                'governance_transaction': governance['id'], 'stalled_lib': current['last_irreversible_block_num'],
                'resumed_lib': settled['last_irreversible_block_num'],
            })

        def migrate(self):
            for algorithm in ('MLDSA87', 'FALCON1024', 'MLDSA65'):
                self.activate(algorithm + '_FINALITY')
            premature = self.cli(['set', 'contract', 'eosio', self.pq_bios, '-p', 'eosio@active', '-j'], success=False)
            self.expect_rejection(premature, 'Falcon-512 intrinsic gated independently from the other PQ schemes',
                                  (3070003, 'wasm_serialization_error', 'env.verify_falcon512_finalizer_key unresolveable'))
            self.activate('FALCON512_FINALITY')
            self.deploy_contract(self.pq_bios)
            for algorithm in self.roles:
                self.register(algorithm)
            before = self.rpc('chain/get_finalizer_info')['active_finalizer_policy']
            self.check('Neither feature activation nor registration changes the BLS committee', self.matches(before, 'BLS'))
            self.result['rejected_mixed_policies'] = []
            for first, second in combinations(self.roles, 2):
                mixed = self.policy(self.roles[first][1])
                mixed['finalizers'][-1]['key_id'] = self.roles[second][1]
                self.action('setpqfin', mixed, success=False,
                            expected_error=(3050003, 'eosio_assert_message_exception',
                                            'Mixed finalizer algorithms are not supported'))
                self.result['rejected_mixed_policies'].append([first, second])
            self.transition('BLS', 'MLDSA87', 'first')
            self.transition('MLDSA87', 'FALCON1024', 'falcon')
            self.result['falcon_snapshot'] = self.rpc('producer/create_snapshot', node=4)
            # Restart two Falcon signers with their ML-DSA keys disabled. These
            # keys will be restored individually in the return transition.
            for index in (2, 3):
                self.restart_signer(index, 'finalizer', False)
                self.wait_lib(node=index, advance=4)
            self.sdk_transaction('WharfKit after Falcon signer restarts', 'restart')
            self.transition('FALCON1024', 'MLDSA65', 'mlsmall')
            self.transition('MLDSA65', 'FALCON512', 'falsmall')
            self.transition('FALCON512', 'MLDSA87', 'back')

        def recovery(self):
            self.stage = 'recovery'
            checkpoint = self.finalized_checkpoint()
            self.stop('node-4')
            self.start_node(4, extra=['--snapshot', self.result['falcon_snapshot']['snapshot_name']],
                            data_dir=self.run / 'snapshot-validator')
            self.verify_recovery('Restore Falcon snapshot and follow return to ML-DSA-87', checkpoint)
            self.verify_key_ids('snapshot restore', 4)
            self.stop('node-4')
            checkpoint = self.finalized_checkpoint()
            # Retain the original validator block log and replay it from genesis.
            data = self.run / 'node-4-data'
            (data / 'state').rename(data / 'state-before-replay')
            self.start_node(4, extra=['--replay-blockchain'], genesis=True)
            self.verify_recovery('Full validation replay across all five policy changes', checkpoint)
            self.verify_key_ids('full replay', 4)
            self.sdk_transaction('WharfKit transaction after validator replay', 'replayed')
            final_lib = min(self.rpc('chain/get_info', node=i)['last_irreversible_block_num'] for i in range(5))
            ids = [self.rpc('chain/get_block', {'block_num_or_id': str(final_lib)}, node=i)['id'] for i in range(5)]
            self.check('All five nodes agree on the final irreversible block', len(set(ids)) == 1, block_num=final_lib, block_id=ids[0])
            self.result['common_irreversible_block'] = {'block_num': final_lib, 'block_id': ids[0]}
            for category in ('transactions', 'governance_transactions', 'deployment_transactions',
                             'setup_transactions', 'native_transactions', 'intrinsic_transactions', 'key_id_transactions'):
                for transaction in self.result[category]:
                    self.verify_canonical_transaction(transaction, nodes=range(5))
            for node in range(5):
                self.verify_key_ids('final agreement', node)
            self.result['final_info'] = [self.rpc('chain/get_info', node=i) for i in range(5)]
            self.result['activated_protocol_features'] = self.rpc('chain/get_activated_protocol_features', {'limit': 100})['activated_protocol_features']

        def evidence(self):
            self.sampling_done.set()
            if self.sampler:
                self.sampler.join(timeout=15)
            self.save('samples.json', self.samples)
            self.save('states.json', self.states)
            self.save('blocks.json', self.blocks)
            with self.wire_lock:
                for proxy in self.proxies:
                    proxy.capture = False
                votes = dict(self.wire_votes)
            self.save('votes.json', votes)
            self.result['captured_votes'] = len(votes)
            self.result['sampler_errors'] = self.sample_errors
            self.check('RPC sampling on ready nodes completed without errors', not self.sample_errors)
            self.check('Captured actual P2P vote messages', len(votes) > 0)
            self.result['independent_verification'] = []
            selected_proofs = []
            verified_counts = {}
            for block_id, block in self.blocks.items():
                if block['block_num'] > self.result['common_irreversible_block']['block_num']:
                    continue
                for extension_id, raw in block.get('block_extensions', []):
                    if extension_id != 3:
                        continue
                    reference_num = int.from_bytes(bytes.fromhex(raw)[:4], 'little')
                    reference = block
                    while reference and int(reference['block_num']) > reference_num:
                        reference = self.blocks.get(reference['previous'])
                    state = self.states.get(reference['id']) if reference and int(reference['block_num']) == reference_num else None
                    if not state or not state.get('finality_digest'):
                        continue
                    generations = tuple(p['generation'] for p in
                                        [state['active_finalizer_policy'], state.get('pending_finalizer_policy')] if p)
                    if verified_counts.get(generations, 0) >= 3:
                        continue
                    canonical = self.rpc('chain/get_block', {'block_num_or_id': str(block['block_num'])}, node=4)
                    if canonical['id'] != block_id:
                        continue
                    verified_counts[generations] = verified_counts.get(generations, 0) + 1
                    selected_proofs.append((block_id, raw, state))
            for name in list(self.processes):
                self.stop(name)
            categories = ('transactions', 'native_transactions', 'intrinsic_transactions', 'key_id_transactions')
            records = [record for category in categories for record in self.result[category]]
            verified = self.sdk('verify-transactions', records=records, publicKeys=self.public,
                                keyIds=self.key_ids, chainId=self.chain_id)
            self.result['independent_transactions'] = {'counts': verified['counts'], 'total': verified['total']}
            self.check('Reconstructed and verified every PQ transaction signature and transaction ID',
                       verified['total'] == len(records) and all(verified['counts'].values()),
                       counts=verified['counts'])
            self.check('Block production remained on K1 through each finality change',
                       bool(selected_proofs) and all(self.blocks[block_id]['producer_signature'].startswith('SIG_K1_')
                                                     for block_id, _, _ in selected_proofs))
            combinations = set()
            for block_id, raw, state in selected_proofs:
                verified = self.sdk('verify-qc', qc=raw, state=state, chainId=self.chain_id)
                combinations.add(tuple((p['algorithm'], p['generation']) for p in verified['proofs']))
                self.result['independent_verification'].append({'containing_block': block_id, **verified})
            for transition in self.result['transitions']:
                active = (transition['from'], transition['active_generation'])
                pending = (transition['to'], transition['new_generation'])
                self.check(f'Independent canonical QCs before, during and after {active} -> {pending}',
                           {(active,), (active, pending), (pending,)} <= combinations)
            selected_votes = []
            selected_counts = {}
            vote_formats = {key_id: algorithm for algorithm, (_, key_id) in self.roles.items()}
            for vote in votes.values():
                raw = bytes.fromhex(vote['wire'])
                state = self.states.get(raw[1:33].hex())
                if not state or not state.get('active_finalizer_policy') or not int(state.get('finality_digest') or '0', 16):
                    continue
                algorithm = 'BLS' if raw[34] == 96 else vote_formats[raw[35]]
                identity = (algorithm, state['active_finalizer_policy']['generation'],
                            state.get('pending_finalizer_policy', {}).get('generation') if state.get('pending_finalizer_policy') else None)
                if selected_counts.get(identity, 0) >= 8:
                    continue
                selected_counts[identity] = selected_counts.get(identity, 0) + 1
                selected_votes.append(vote)
            self.save('verified-vote-sample.json', selected_votes)
            selected_ids = {bytes.fromhex(vote['wire'])[1:33].hex() for vote in selected_votes}
            selected_states = {block_id: self.states[block_id] for block_id in selected_ids}
            self.result['independent_votes'] = self.sdk('verify-votes', votes=selected_votes, states=selected_states, chainId=self.chain_id)
            self.result['independent_votes']['sampled'] = len(selected_votes)
            self.result['independent_votes']['captured'] = len(votes)
            counts = self.result['independent_votes']['counts']
            self.check('Independently verified sampled P2P votes from BLS and all four PQ algorithms',
                       all(counts[scheme] > 0 for scheme in ('BLS', *self.roles))
                       and sum(counts.values()) == len(selected_votes), **counts)

        def finish(self):
            self.sampling_done.set()
            if self.sampler:
                self.sampler.join(timeout=15)
            for proxy in self.proxies:
                proxy.close()
            finished = super().finish()
            if self.result.get('status') == 'failed':
                self.save('samples.json', self.samples)
                self.save('states.json', self.states)
                self.save('blocks.json', self.blocks)
                with self.wire_lock:
                    self.save('votes.json', self.wire_votes)
            return finished

    return ConsensusTest


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--contracts-build', type=Path, help='Use BIOS artifacts from a system-contracts CMake build')
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--wharfkit', type=Path, required=True)
    parser.add_argument('--node', default='node')
    parser.add_argument('--output', type=Path, default=Path(tempfile.gettempdir()) / 'pq-four-runs')
    parser.add_argument('--contract', type=Path, default=Path(__file__).resolve().with_name('contract'))
    parser.add_argument('--baseline-only', action='store_true')
    args = parser.parse_args()
    if not __debug__:
        parser.error('Integration checks require Python assertions')
    args.legacy_keosd = None
    for name in ('source', 'build', 'wharfkit', 'output', 'contract'):
        setattr(args, name, getattr(args, name).resolve())
    if not all((args.contract / name).is_file() for name in ('pqcheck.wasm', 'pqcheck.abi')):
        parser.error('Compile pqcheck.wasm and pqcheck.abi in the --contract directory first')
    os.umask(0o077)
    sys.dont_write_bytecode = True
    helper_path = Path(__file__).resolve().parents[1] / 'cleos/run_cleos_pq.py'
    spec = importlib.util.spec_from_file_location('pq_helpers', helper_path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    test = build_test(helper)(args)
    code = 0
    try:
        test.baseline()
        if not args.baseline_only:
            test.migrate()
            test.recovery()
            test.evidence()
        test.result['status'] = 'passed'
    except Exception:
        code = 1
        test.result['status'] = 'failed'
        test.result['error'] = test.redact(traceback.format_exc())
        print(test.result['error'], flush=True)
    finally:
        if not test.finish():
            code = 1
    print('RESULTS ' + str(test.run / 'results.json'), flush=True)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
