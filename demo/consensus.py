"""Consensus migration and explorer evidence for the local Spring demo."""


class ConsensusDemo:
    def node_config(self, index):
        config = super().node_config(index)
        if index < len(self.accounts):
            # Keep the block signer independent of the account and finalizer keys.
            # No restart is needed when the new producer schedule takes effect.
            role = self.accounts[index] + '_producer'
            if role not in self.keys:
                self.keys[role], self.public[role] = self.generate('MLDSA87')
                self.save('public-keys.json', self.public)
            with (config / 'config.ini').open('a') as stream:
                stream.write(f'signature-provider = {self.public[role]}=KEY:{self.keys[role]}\n')
        return config

    @staticmethod
    def _transaction_summary(receipt):
        trx = receipt['trx']
        if isinstance(trx, str):
            return {'id': trx, 'actions': [], 'algorithms': []}
        actions = trx.get('transaction', {}).get('actions', [])
        return {'id': trx['id'], 'actions': [a['account'] + '::' + a['name'] for a in actions],
                'algorithms': [s.split('_', 2)[1] for s in trx.get('signatures', [])]}

    @staticmethod
    def _proof_algorithm(proof):
        # get_block renders a BLS aggregate as a string and a PQ proof as a
        # homogeneous signature array. Determine the scheme from this QC,
        # never from the head's current finalizer policy.
        if not proof:
            return None
        sig = proof['sig']
        if isinstance(sig, str):
            return 'BLS'
        sizes = {4627: 'MLDSA87', 1280: 'FALCON1024', 3309: 'MLDSA65', 666: 'FALCON512'}
        size, = {len(entry) for entry in sig}
        return sizes[size]

    def _raw_qc(self, block_id):
        # Pin the second lookup to the same block, even if the head has changed.
        raw = self.blocks.get(block_id)
        if raw is None:
            raw = self.rpc('chain/get_raw_block', {'block_num_or_id': block_id})
        return next(data for extension, data in raw.get('block_extensions', []) if extension == 3)

    def block_summary(self, number):
        block = self.rpc('chain/get_block', {'block_num_or_id': str(number)})
        qc = (block.get('qc_extension') or {}).get('qc')
        signature = block['producer_signature']
        return {
            'number': block['block_num'], 'id': block['id'], 'producer': block['producer'],
            'timestamp': block['timestamp'], 'signature': signature, 'algorithm': signature.split('_', 2)[1],
            'transactions': len(block['transactions']),
            'transactionsList': [self._transaction_summary(receipt) for receipt in block['transactions']],
            'finality': self._proof_algorithm(qc['active_policy_sig']) if qc else None,
            'pendingFinality': self._proof_algorithm(qc.get('pending_policy_sig')) if qc else None,
            'qcBlock': qc['block_num'] if qc else None,
            'qcBytes': len(self._raw_qc(block['id'])) // 2 if qc else None,
        }

    def _committee_active(self, algorithm):
        for node in range(5):
            info = self.rpc('chain/get_finalizer_info', node=node)
            if info.get('pending_finalizer_policy') or not self.matches(info['active_finalizer_policy'], algorithm):
                return False
        return True

    def switch_consensus(self):
        self.stage = 'consensus'
        self.progress('激活测试 BIOS 所需的最终性接口')
        # The current test BIOS imports a PoP verifier for each supported scheme.
        # Enabling these APIs leaves the active BLS committee unchanged.
        for algorithm in self.roles:
            self.activate(algorithm + '_FINALITY')
        self.deploy_contract(self.pq_bios)
        self.check('BLS is still active before finalizer enrollment', self._committee_active('BLS'))

        role, key_id = self.roles['MLDSA87']
        for index, account in enumerate(self.accounts, 1):
            self.progress(f'登记 {account} 的 ML-DSA-87 最终性密钥及持有证明（{index}/4）')
            proof = self.sdk('pop', backup=str(self.backup), key=account + '_' + role,
                             chainId=self.chain_id, account=account)
            self.sdk_action('regpqkey', {'account': account, 'key_id': key_id,
                                         'public_key': proof['public_key'], 'proof': proof['proof']},
                            actor=account, key=account + '_account')

        self.progress('提交 3/4 最终性策略，等待新旧委员会完成交接')
        self.sdk_action('setpqfin', self.policy(key_id))
        self.wait(lambda: self._committee_active('MLDSA87'), timeout=150)

        self.progress('启用 ML-DSA-87 出块签名，等待新的出块计划生效')
        self.activate('MLDSA87_BLOCK_SIGNATURES')
        schedule = []
        for account in self.accounts:
            key = {'key': self.public[account + '_producer'], 'weight': 1}
            authority = ['block_signing_authority_v0', {'threshold': 1, 'keys': [key]}]
            schedule.append({'producer_name': account, 'authority': authority})
        self.sdk_action('setprods', {'schedule': schedule})

        def producing():
            info = self.rpc('chain/get_info')
            block = self.rpc('chain/get_raw_block', {'block_num_or_id': info['last_irreversible_block_id']})
            return block['producer_signature'].startswith('SIG_MLDSA87_')

        self.wait(producing, timeout=180)
        self.stage = 'pq'

    def inspect_consensus(self, pq):
        signer, algorithm = ('MLDSA87', 'MLDSA87') if pq else ('K1', 'BLS')
        self.progress('核对五个节点的不可逆区块和最终性委员会')
        self.wait(lambda: self._committee_active(algorithm), timeout=120)

        def sample():
            # During a handover, a PQ-signed block can carry a QC for a previous
            # policy. Select a settled block whose referenced state was captured.
            height = min(self.rpc('chain/get_info', node=i)['last_irreversible_block_num'] for i in range(5))
            for number in range(height, max(0, height - 8), -1):
                block = self.block_summary(number)
                if block['algorithm'] != signer or block['finality'] != algorithm or block['pendingFinality']:
                    continue
                ref = self.rpc('chain/get_block', {'block_num_or_id': str(block['qcBlock'])}, node=4)
                state = self.states.get(ref['id'])
                if not state or not state.get('finality_digest') or state.get('pending_finalizer_policy'):
                    continue
                if self.matches(state['active_finalizer_policy'], algorithm):
                    return block, state

        block, state = self.wait(sample, timeout=90)
        self.check('All five nodes agree on the irreversible sample',
                   all(self.rpc('chain/get_block', {'block_num_or_id': str(block['number'])}, node=i)['id']
                       == block['id'] for i in range(1, 5)))
        self.progress('使用 WharfKit 按被引用区块的历史策略独立验证 QC')
        verified = self.sdk('verify-qc', qc=self._raw_qc(block['id']), state=state, chainId=self.chain_id)
        proof, = verified['proofs']
        self.check('QC references the canonical block and matches its finalizer policy',
                   verified['blockId'] == state['block_id'] and verified['blockNum'] == block['qcBlock']
                   and verified['bytes'] == block['qcBytes'] and proof['algorithm'] == algorithm)
        block.update(verified=True, verifiedNodes=5, qcVotes=proof['signatures'],
                     qcSignatures=1 if algorithm == 'BLS' else proof['signatures'],
                     threshold=int(proof['threshold']), qcBlockId=verified['blockId'])
        return block
