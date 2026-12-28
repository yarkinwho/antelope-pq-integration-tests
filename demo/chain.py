"""An isolated five-node chain and the fixed set of operations exposed by the demo."""
from datetime import datetime, timezone
import importlib.util
from pathlib import Path

from consensus import ConsensusDemo


HERE = Path(__file__).resolve().parent
CLASSICAL = ('K1', 'R1', 'WA')
PQ = 'MLDSA87'


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_chain(args, app):
    integration = HERE.parent
    helper = load(integration / 'cleos/run_cleos_pq.py')
    parent = load(integration / 'four-pq/run_consensus_pq.py').build_test(helper)

    class Chain(ConsensusDemo, parent):
        def __init__(self):
            super().__init__(args)
            self.signers['finalizer'] = set(range(4))
            for proxy in self.proxies:
                proxy.capture = False
            self.snapshots = {}
            self.index = {}
            self.step = 0
            self.progress = app.progress

        def start(self, name, arguments, binary=None):
            if name.startswith('node-'):
                self.progress('启动本地节点 ' + str(int(name[-1]) + 1) + ' / 5')
            super().start(name, arguments, binary=binary)

        def wait(self, condition, timeout=60):
            def check():
                if app.done.is_set():
                    raise RuntimeError('Stopping the local chain')
                return condition()
            return super().wait(check, timeout=timeout)

        def activate(self, codename):
            if codename == 'SAVANNA' and not self.step:
                self.progress('激活 Savanna，建立 K1 出块和 BLS 最终性')
            super().activate(codename)

        def sample(self):
            # Store only recent states for QC verification. Snapshots selected by
            # steps 1 and 7 are retained separately for historical inspection.
            while not self.sampling_done.is_set():
                try:
                    state = self.rpc('chain/get_finalizer_info')
                    block_id = state.get('block_id')
                    if block_id and block_id not in self.states:
                        self.states[block_id] = state
                        if len(self.states) > 160:
                            self.states.pop(next(iter(self.states)))
                except (ConnectionError, OSError, ValueError):
                    pass
                self.sampling_done.wait(0.20)

        def test_accounts(self):
            self.progress('部署 hello 合约并检查五个节点的初始状态')
            self.keys['alice'], self.public['alice'] = self.generate('K1')
            created = self.cli_json(['create', 'account', 'eosio', 'hello', self.public['bootstrap'],
                                     '-p', 'eosio@active', '-j'])
            self.confirm(created, 'K1')
            response = self.cli_json(['set', 'contract', 'hello', HERE / 'contract', 'hello.wasm', 'hello.abi',
                                      '-p', 'hello@active', '-j'])
            self.confirm(response, 'K1')
            assert self._committee_active('BLS')
            assert not any(name.startswith('DISABLE_') and name.endswith('_TRANSACTION_SIGNATURES')
                           for name in self.active())
            app.update(chainId=self.chain_id, keys=self.wallet(False, False, False))

        def wallet(self, registered, added, retired):
            return [{'algorithm': 'K1', 'publicKey': self.public['alice'], 'keyId': None,
                     'registered': registered, 'enabled': registered and not retired},
                    {'algorithm': PQ, 'publicKey': self.public['sdk'], 'keyId': self.key_ids['sdk'],
                     'registered': added, 'enabled': added}]

        def active(self, node=0):
            features = self.rpc('chain/get_activated_protocol_features', {'limit': 100}, node=node)
            return {self.feature_names[f['feature_digest']]: f['activation_block_num']
                    for f in features['activated_protocol_features']}

        def confirm(self, response, algorithm):
            trace = response['processed']
            assert not trace.get('except') and trace['receipt']['status'] == 'executed'
            receipt = {'id': response['transaction_id'], 'reported_block_num': trace['block_num']}
            self.verify_canonical_transaction(receipt, nodes=range(5))
            sig, = receipt['canonical_signatures']
            assert sig.startswith('SIG_' + algorithm + '_')
            self.index[receipt['id']] = receipt['block_num']
            return receipt

        def log(self, title, detail, algorithm=None, receipt=None, block=None, code=None):
            app.event({'step': self.step, 'title': title, 'detail': detail, 'algorithm': algorithm,
                       'txId': receipt and receipt['id'], 'block': receipt['block_num'] if receipt else block,
                       'time': datetime.now(timezone.utc).isoformat(timespec='seconds'),
                       'status': 'rejected' if code else 'ok', 'code': code})

        def send(self, key, op, algorithm, title, detail):
            answer = self.transact(key, op)
            receipt = self.confirm(answer['response'], algorithm)
            assert answer['transactionId'] == receipt['id'] and answer['signatures'] == receipt['canonical_signatures']
            self.log(title, detail, algorithm, receipt)
            return receipt

        def inspect(self, pq):
            sample = self.inspect_consensus(pq)
            self.snapshots[sample['number']] = sample
            self.log('验证迁移后的共识' if pq else '验证初始共识',
                     f"5 节点一致 · {sample['algorithm']} 出块 · {sample['finality']} QC 通过独立验签",
                     sample['algorithm'], block=sample['number'])

        def create_alice(self):
            self.progress('用 K1 创建 alice，并等待五个节点确认')
            auth = self.authority(self.public['alice'])
            op = self.operation('eosio', 'newaccount', 'eosio',
                                {'creator': 'eosio', 'name': 'alice', 'owner': auth, 'active': auth})
            self.send('bootstrap', op, 'K1', '创建 alice', 'eosio::newaccount · alice@active 使用 K1')
            app.update(account='alice', keys=self.wallet(True, False, False))
            self.say('K1', 'Hello, world!')

        def enable_pq(self):
            self.progress('激活四种 PQ 交易签名，保留现有出块和最终性策略')
            self.activate('FALCON512_AUTH')
            names = {name + '_AUTH' for name in self.roles}
            self.wait(lambda: all(names <= self.active(node).keys() for node in range(5)))
            assert self._committee_active('BLS')
            block = max(self.active()[name] for name in names)
            self.wait(lambda: self.rpc('chain/get_info')['last_irreversible_block_num'] >= block)
            app.update(pqEnabled=True)
            self.log('启用 PQ 交易签名', 'ML-DSA-65 / 87 和 Falcon-512 / 1024 已激活，BLS 最终性保持不变', block=block)

        def update_auth(self, actor, permission, authority, key, title, detail):
            op = self.operation('eosio', 'updateauth', actor,
                                {'account': actor, 'permission': permission,
                                 'parent': 'owner' if permission == 'active' else '', 'auth': authority}, 'owner')
            return self.send(key, op, 'K1', title, detail)

        def add_pq(self):
            self.progress('用现有 K1 权限登记 ML-DSA-87，并核对链上 KeyID')
            auth = self.authority(self.public['alice'])
            auth['keys'].append({'key': self.public['sdk'], 'weight': 1})
            self.update_auth('alice', 'active', auth, 'alice', '添加 ML-DSA-87 公钥', 'alice@active · K1 和 PQ 任一签名均可授权')
            self.update_auth('alice', 'owner', self.authority(self.public['mlOwner']), 'alice',
                             '迁移 alice@owner', '独立的 ML-DSA-87 恢复密钥')
            for node in range(5):
                perms = self.rpc('chain/get_account', {'account_name': 'alice'}, node=node)['permissions']
                authorities = {perm['perm_name']: perm['required_auth'] for perm in perms}
                assert authorities['owner'] == self.authority(self.key_ids['mlOwner'])
                active = authorities['active']
                assert active['threshold'] == 1 and [k['key'] for k in active['keys']] == [
                    self.public['alice'], self.key_ids['sdk']]
            app.update(keys=self.wallet(True, True, False))

        def greeting(self, node=0):
            result = self.rpc('chain/get_table_rows', {'code': 'hello', 'scope': 'hello', 'table': 'greetings',
                                                       'json': True, 'limit': 1}, node=node)
            if not result['rows']:
                return None
            row, = result['rows']
            assert row['user'] == 'alice'
            return {'count': int(row['count']), 'message': row['message']}

        def say(self, algorithm, message):
            key = 'alice' if algorithm == 'K1' else 'sdk'
            before = self.greeting()
            op = self.operation('hello', 'hi', 'alice', {'user': 'alice', 'message': message})
            scheme = 'ML-DSA-87' if algorithm == PQ else algorithm
            self.progress('使用 ' + scheme + ' 签署 hello::hi，等待节点返回结果')
            if algorithm == 'K1' and 'DISABLE_K1_TRANSACTION_SIGNATURES' in self.active():
                result = self.transact(key, op, expected_error=('K1 rejected by Spring', 3010017))
                assert any((entry.get('exception') or {}).get('name') == 'disabled_signature_type'
                           for entry in result['requests'])
                assert before == self.greeting() == self.greeting(4)
                self.log('K1 已被拒绝', 'disabled_signature_type · 合约调用次数不变', 'K1', code=3010017)
                return
            self.send(key, op, algorithm, 'hello::hi 执行成功', 'Hello, alice! ' + message)
            expected = {'count': (before or {}).get('count', 0) + 1, 'message': message}
            assert all(self.greeting(node) == expected for node in range(5))
            app.update(greeting=expected)

        def retire(self):
            # BP voting and block keys are independent of the transaction keys.
            # Move the BP accounts and contract administrator before disabling K1.
            for actor in (*self.accounts, 'hello'):
                self.progress('迁移 ' + actor + ' 的 active 和 owner 交易权限')
                actions = []
                for permission in ('active', 'owner'):
                    role = actor + '_new_' + permission
                    self.keys[role], self.public[role] = self.generate(PQ)
                    op = self.operation('eosio', 'updateauth', actor,
                                        {'account': actor, 'permission': permission,
                                         'parent': 'owner' if permission == 'active' else '',
                                         'auth': self.authority(self.public[role])}, 'owner')
                    actions.append(op['action'])
                current = 'bootstrap' if actor == 'hello' else actor + '_account'
                answer = self.sdk('transact', privateKey=self.keys[current], chainId=self.chain_id,
                                  permissionLevel=actor + '@owner', args={'actions': actions})
                receipt = self.confirm(answer['response'], 'K1')
                self.log('迁移 ' + actor + ' 的交易权限', 'active 和 owner 使用独立的 ML-DSA-87 密钥', 'K1', receipt)
            self.progress('先迁移 eosio 管理权限，确保仍可用 PQ 执行后续操作')
            for permission in ('active', 'owner'):
                key = 'admin_' + permission
                self.keys[key], self.public[key] = self.generate(PQ)
                self.update_auth('eosio', permission, self.authority(self.public[key]), 'bootstrap',
                                 '迁移 eosio@' + permission, '使用独立的 ML-DSA-87 管理密钥')
            self.progress('用 ML-DSA-87 在同一交易中退役 K1、R1 和 WebAuthn 交易签名')
            gates = ['DISABLE_' + name + '_TRANSACTION_SIGNATURES' for name in CLASSICAL]
            actions = [self.operation('eosio', 'activate', 'eosio',
                                      {'feature_digest': self.features[name]['feature_digest']})['action'] for name in gates]
            response = self.sdk('transact', privateKey=self.keys['admin_active'], chainId=self.chain_id,
                                permissionLevel='eosio@active', args={'actions': actions})
            receipt = self.confirm(response['response'], PQ)
            block = receipt['block_num'] + 1
            for node in range(5):
                self.wait(lambda: self.rpc('chain/get_info', node=node)['last_irreversible_block_num'] >= block)
                enabled = self.active(node)
                assert all(enabled[name] == block for name in gates)
            app.update(retired=True, keys=self.wallet(True, True, True))
            self.log('退役传统交易签名', f'从区块 #{block} 起拒绝 K1、R1、WA · 仅作用于交易外层签名', PQ, receipt)

        def execute(self, number, algorithm=None, message=None):
            self.step = number
            if number in (3, 6) and self.cli(['wallet', 'keys'], success=False).returncode:
                # keosd can auto-lock while the presenter pauses between steps.
                self.unlock()
            if number == 0:
                self.say(algorithm, message)
            elif number == 1:
                self.inspect(False)
            elif number == 2:
                self.create_alice()
            elif number == 3:
                self.enable_pq()
            elif number == 4:
                self.add_pq()
            elif number == 5:
                self.say(PQ, 'Hello from ML-DSA-87')
            elif number == 6:
                self.switch_consensus()
                self.log('共识切换完成', '4 个 BP · 3/4 最终性门槛 · ML-DSA-87 出块和最终性')
            elif number == 7:
                self.inspect(True)
            elif number == 8:
                self.say('K1', 'K1 after consensus migration')
                self.say(PQ, 'PQ after consensus migration')
            elif number == 9:
                self.retire()
            elif number == 10:
                self.say('K1', 'Retired key test')
                self.say(PQ, 'PQ after retirement')

    return Chain()
