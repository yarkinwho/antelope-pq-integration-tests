#!/usr/bin/env node
// Each invocation is a fresh SDK process. Private inputs arrive on stdin or
// through the runner's private key backup; stdout contains public evidence.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {createRequire} from 'node:module'
import {readFile, writeFile} from 'node:fs/promises'
import {resolve} from 'node:path'

const wharfkitIndex = process.argv.indexOf('--wharfkit')
assert(wharfkitIndex > 0, '--wharfkit is required')
const wharfkit = resolve(process.argv[wharfkitIndex + 1])
const require = createRequire(`${wharfkit}/packages/wallet-plugin-privatekey/package.json`)
const {
    APIClient, Name, PrivateKey, PublicKey, Serializer, Session, Signature, Transaction,
} = require('@wharfkit/session')
const {WalletPluginPrivateKey} = require('./lib/wallet-plugin-privatekey.js')
const cryptoRequire = createRequire(`${wharfkit}/packages/antelope/package.json`)
const {ml_dsa87, ml_dsa65} = cryptoRequire('@noble/post-quantum/ml-dsa.js')
const {falcon1024padded, falcon512padded} = cryptoRequire('@noble/post-quantum/falcon.js')
const {
    signFalconFinalizerProof, verifyFalconFinalizerProof,
    signFinalizerProof, verifyFinalizerProof,
} = cryptoRequire('./lib/antelope.js')
const {bls12_381} = cryptoRequire('@noble/curves/bls12-381.js')

let source = ''
for await (const chunk of process.stdin) source += chunk
const input = JSON.parse(source)
const secrets = []
const requests = []
const redact = (value) => {
    let result = String(value)
    for (const secret of secrets) result = result.split(secret).join('[REDACTED]')
    return result.replace(/PVT_(?:MLDSA87|FALCON1024|MLDSA65|FALCON512)_[1-9A-HJ-NP-Za-km-z]+/g, '[REDACTED PQ PRIVATE KEY]')
}

async function encodedKey() {
    let value = input.privateKey
    if (input.backup) {
        const backup = JSON.parse(await readFile(input.backup, 'utf8'))
        secrets.push(...Object.values(backup))
        value = backup[input.key || 'active']
    }
    assert.equal(typeof value, 'string', 'A private key is required')
    secrets.push(value)
    return value
}

async function trackedFetch(url, options) {
    const response = await fetch(url, options)
    const evidence = {path: new URL(String(url)).pathname, status: response.status}
    try {
        const body = await response.clone().json()
        const exception = body?.processed?.except || body?.error
        if (exception) {
            evidence.exception = {
                code: exception.code,
                name: exception.name,
                message: exception.message || exception.what,
                details: [...(exception.details || []), ...(exception.stack || [])]
                    .map((item) => redact(item.message || item.format || '')),
            }
        }
        if (body?.transaction_id) evidence.transactionId = body.transaction_id
        if (body?.processed?.receipt) evidence.receipt = body.processed.receipt
    } catch {
        // Non-JSON errors remain visible through HTTP status and the SDK error.
    }
    requests.push(evidence)
    return response
}

function validateEmptyContextFreeData(value) {
    assert(!value?.context_free_actions?.length, 'Context-free actions are outside this test')
    assert(!value?.transaction?.context_free_actions?.length, 'Context-free actions are outside this test')
    assert(!value?.context_free_data?.length, 'Non-empty context-free data is outside this test')
    assert(!value?.transaction?.context_free_data?.length, 'Non-empty context-free data is outside this test')
}


const context = (value) => new TextEncoder().encode(value)
// The QC format is independent of the signature/public-key variant tag.
const algorithms = {
    1: {name: 'MLDSA87', tag: 3, hash: 1, publicKeySize: 2592, signatureSize: 4627, impl: ml_dsa87},
    2: {name: 'FALCON1024', tag: 4, hash: 1, publicKeySize: 1793, signatureSize: 1280, impl: falcon1024padded},
    3: {name: 'MLDSA65', tag: 5, hash: 0, publicKeySize: 1952, signatureSize: 3309, impl: ml_dsa65},
    4: {name: 'FALCON512', tag: 6, hash: 0, publicKeySize: 897, signatureSize: 666, impl: falcon512padded},
}
const byName = Object.fromEntries(Object.values(algorithms).map((scheme) => [scheme.name, scheme]))
const emptyCounts = () => Object.fromEntries(Object.keys(byName).map((name) => [name, 0]))

function publicKeyBytes(algorithm, text) {
    const key = PublicKey.from(text)
    assert.equal(key.type, algorithm)
    assert.equal(key.data.length, byName[algorithm].publicKeySize)
    assert.equal(Serializer.encode({object: key}).array[0], byName[algorithm].tag)
    return key.data.array
}

function base58(bytes) {
    const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    let result = ''
    for (let n = BigInt('0x' + bytes.toString('hex')); n > 0n; n /= 58n) {
        result = alphabet[Number(n % 58n)] + result
    }
    for (const byte of bytes) {
        if (byte !== 0) break
        result = '1' + result
    }
    return result
}

// Recompute the identifier and the text checksum without using the SDK hash/codec.
function verifyKeyId(text) {
    const key = PublicKey.from(text)
    const scheme = byName[key.type]
    const bytes = publicKeyBytes(scheme.name, text)
    const digest = createHash(scheme.hash ? 'sha512' : 'sha256').update('Antelope-KeyID-v1')
        .update(Buffer.from([scheme.tag, scheme.hash])).update(bytes).digest()
    const data = Buffer.concat([Buffer.from([scheme.hash]), digest])
    const type = scheme.name + 'ID'
    const checksum = createHash('ripemd160').update(data).update(type).digest().subarray(0, 4)
    const expected = 'PUB_' + type + '_' + base58(Buffer.concat([data, checksum]))
    const id = key.toKeyId()
    assert.equal(id.type, type)
    assert.equal(String(id), expected)
    assert(data.equals(id.data.array))
    assert(Buffer.concat([Buffer.from([scheme.tag + 4]), data]).equals(Serializer.encode({object: id}).array))
    assert(PublicKey.from(expected).equals(id))
    assert(key.matches(id) && id.matches(key) && !key.equals(id))
    return expected
}

function verifyRaw(algorithm, signature, key, purpose, message) {
    const scheme = byName[algorithm]
    const domain = context('Antelope-' + algorithm.replace('FALCON', 'Falcon') + '-' + purpose + '-v1')
    assert.equal(key.length, scheme.publicKeySize)
    assert.equal(signature.length, scheme.signatureSize)
    const valid = algorithm.startsWith('FALCON')
        ? scheme.impl.verify(signature, Buffer.concat([domain, message]), key)
        : scheme.impl.verify(signature, message, key, {context: domain})
    assert(valid, 'Independent ' + algorithm + ' ' + purpose + ' verification failed')
}

function verifyVote(algorithm, signature, key, chainId, message) {
    verifyRaw(algorithm, signature, key, 'Finality', Buffer.concat([chainId, message]))
}

const littleInteger = (bytes) => BigInt('0x' + Buffer.from(bytes).reverse().toString('hex'))
const blsPublic = (text) => {
    const data = Buffer.from(text.slice('PUB_BLS_'.length), 'base64url')
    assert.equal(data.length, 100)
    return bls12_381.G1.Point.fromAffine({x: littleInteger(data.subarray(0, 48)), y: littleInteger(data.subarray(48, 96))})
}
const blsSignature = (data) => bls12_381.G2.Point.fromAffine({
    x: {c0: littleInteger(data.subarray(0, 48)), c1: littleInteger(data.subarray(48, 96))},
    y: {c0: littleInteger(data.subarray(96, 144)), c1: littleInteger(data.subarray(144, 192))},
})

class Reader {
    constructor(hex) { this.data = Buffer.from(hex, 'hex'); this.offset = 0 }
    read(size) {
        assert(this.offset + size <= this.data.length, 'Truncated consensus encoding')
        const result = this.data.subarray(this.offset, this.offset + size)
        this.offset += size
        return result
    }
    byte() { return this.read(1)[0] }
    varuint() {
        let result = 0
        for (let shift = 0; shift <= 28; shift += 7) {
            const byte = this.byte()
            result += (byte & 127) * 2 ** shift
            if (!(byte & 128)) return result
        }
        throw new Error('Invalid varuint')
    }
    bitset() {
        const present = this.byte()
        assert(present === 0 || present === 1)
        if (!present) return null
        const size = this.varuint()
        assert(size <= 128)
        const data = this.read(Math.ceil(size / 8))
        if (size % 8) assert.equal(data.at(-1) >>> (size % 8), 0)
        return Array.from({length: size}, (_, i) => Boolean(data[i >> 3] & (1 << (i % 8))))
    }
    proof() {
        const strong = this.bitset()
        const weak = this.bitset()
        const size = this.varuint()
        if (size === 192) return {strong, weak, algorithm: 'BLS', signature: this.read(192)}
        assert.equal(size, 0)
        const scheme = algorithms[this.varuint()]
        assert(scheme, 'Unknown PQ proof type')
        const count = this.varuint()
        assert(count <= 128)
        return {strong, weak, algorithm: scheme.name, signatures: Array.from({length: count}, () => this.read(scheme.signatureSize))}
    }
}

function verifyProof(proof, policy, chainId, digest) {
    assert(policy?.finalizers?.length > 0, 'Missing policy for QC proof')
    const count = policy.finalizers.length
    assert(policy.finalizers.every((member) => member.public_key.startsWith('PUB_' + proof.algorithm + '_')),
        'Each QC proof must match all keys in its policy')
    if (proof.strong) assert.equal(proof.strong.length, count)
    if (proof.weak) assert.equal(proof.weak.length, count)
    let strongWeight = 0n
    let totalWeight = 0n
    const votes = []
    for (let i = 0; i < count; i++) {
        const strong = proof.strong?.[i] || false
        const weak = proof.weak?.[i] || false
        assert(!(strong && weak), 'Conflicting strong/weak bitmap')
        if (!strong && !weak) continue
        const member = policy.finalizers[i]
        const weight = BigInt(member.weight)
        totalWeight += weight
        if (strong) strongWeight += weight
        const message = strong ? digest : Buffer.concat([digest, Buffer.from('WEAK')])
        votes.push({member, index: i, strong, message})
    }
    const threshold = BigInt(policy.threshold)
    assert((proof.weak ? totalWeight : strongWeight) >= threshold, 'QC lacks quorum weight')
    if (proof.algorithm !== 'BLS') {
        assert.equal(votes.length, proof.signatures.length, 'Bitmap/signature count mismatch')
        votes.forEach((vote, i) => {
            const key = publicKeyBytes(proof.algorithm, vote.member.public_key)
            verifyVote(proof.algorithm, proof.signatures[i], key, chainId, vote.message)
        })
    } else {
        const bls = bls12_381.longSignatures
        const items = votes.map((vote) => ({publicKey: blsPublic(vote.member.public_key), message: bls.hash(vote.message)}))
        assert(bls.verifyBatch(blsSignature(proof.signature), items), 'Independent BLS QC verification failed')
    }
    return {algorithm: proof.algorithm, generation: policy.generation, signatures: votes.length,
        strongWeight: String(strongWeight), totalWeight: String(totalWeight), threshold: String(threshold),
        memberIndexes: votes.map((vote) => vote.index)}
}

// Reconstruct the transaction, including the chain ID and empty context-free hash.
// Check both the SDK API and the raw PQ signature over the declared domain.
function verifyTransaction(record) {
    validateEmptyContextFreeData(record.transaction)
    const tx = Transaction.from(record.transaction)
    const digest = tx.signingDigest(input.chainId)
    const key = PublicKey.from(record.public_key)
    const scheme = record.algorithm
    assert.equal(record.id, String(tx.id))
    assert.equal(record.digest, String(digest))
    assert.equal(record.signatures.length, 1)
    const signature = Signature.from(record.signatures[0])
    assert.equal(signature.type, scheme)
    assert.equal(key.type, scheme)
    assert(signature.verifyDigest(digest, key))
    assert(signature.recoverDigest(digest).equals(key))

    const encoded = signature.data.array
    const raw = encoded.subarray(key.data.length)
    assert(Buffer.from(encoded.subarray(0, key.data.length)).equals(key.data.array))
    assert.equal(Serializer.encode({object: signature}).array[0], byName[scheme].tag)
    const id = key.toKeyId()
    assert.equal(String(id), input.keyIds[record.key_role])
    assert(!signature.verifyDigest(digest, id), 'A reference is not a verification key')
    if (record.retained_id) {
        assert.equal(record.retained_id, String(id))
        const [action] = record.transaction.actions
        assert.equal(action.account, 'eosio')
        assert.equal(action.name, 'updateauth')
        const name = (value) => Serializer.encode({object: Name.from(value)}).array
        const payload = Buffer.concat([
            name(action.authorization[0].actor), name('before'), name('active'),
            Buffer.from([2, 0, 0, 0, 1]), // uint32 threshold followed by one key
            Serializer.encode({object: id}).array,
            Buffer.from([2, 0, 0, 0]), // uint16 weight, no accounts or waits
        ])
        assert.equal(action.data, payload.toString('hex'), 'Signed updateauth must retain the ID')
    }
    verifyRaw(scheme, raw, key.data.array, 'Digest', digest.array)
    return scheme
}

async function transactionCommand() {
    if (input.command === 'key-ids') {
        const keyIds = Object.fromEntries(Object.entries(input.publicKeys)
            .map(([role, text]) => [role, verifyKeyId(text)]))
        return {keyIds}
    }
    if (input.command === 'derive') {
        const key = PrivateKey.from(await encodedKey())
        return {publicKey: String(key.toPublic())}
    }
    if (input.command === 'sign-digest') {
        const key = PrivateKey.from(await encodedKey())
        const sig = key.signDigest(input.digest)
        assert(sig.verifyDigest(input.digest, key.toPublic()))
        return {digest: input.digest, sig: String(sig), key: String(key.toPublic())}
    }
    if (input.command === 'verify-transactions') {
        const counts = emptyCounts()
        const seen = new Set()
        for (const record of input.records) {
            assert(!seen.has(record.id), 'Repeated transaction in sample')
            seen.add(record.id)
            assert.deepEqual(record.signatures, record.canonical_signatures)
            assert.deepEqual(record.canonical_nodes, [0, 1, 2, 3, 4])
            assert.equal(record.public_key, input.publicKeys[record.key_role])
            counts[verifyTransaction(record)]++
        }
        assert(Object.values(counts).every((count) => count > 0))
        return {counts, total: seen.size}
    }
    return null
}

async function consensusCommand() {
    if (input.command === 'generate-consensus') {
        const keys = {bootstrap: PrivateKey.generate('K1')}
        for (const [algorithm, [, active]] of Object.entries(input.clients)) {
            keys[active] = PrivateKey.generate(algorithm)
        }
        for (const account of input.accounts) {
            keys[account + '_account'] = PrivateKey.generate('K1')
            keys[account + '_legacy_producer'] = PrivateKey.generate('K1')
            for (const [algorithm, [role]] of Object.entries(input.roles)) {
                keys[account + '_' + role] = PrivateKey.generate(algorithm)
            }
        }
        const backup = Object.fromEntries(Object.entries(keys).map(([name, key]) => [name, String(key)]))
        const publicKeys = Object.fromEntries(Object.entries(keys).map(([name, key]) => [name, String(key.toPublic())]))
        secrets.push(...Object.values(backup))
        await writeFile(input.backup, JSON.stringify(backup) + '\n', {mode: 0o600, flag: 'wx'})
        return {publicKeys}
    }
    if (input.command === 'pop') {
        const encoded = await encodedKey()
        const key = PrivateKey.from(encoded)
        const publicKey = key.toPublic()
        if (encoded.startsWith('PVT_FALCON')) {
            const proof = signFalconFinalizerProof(encoded, input.chainId, input.account)
            assert(verifyFalconFinalizerProof(String(publicKey), proof, input.chainId, input.account))
            return {public_key: String(publicKey.data), proof: String(proof)}
        }
        const proof = signFinalizerProof(key, input.chainId, input.account)
        assert(verifyFinalizerProof(publicKey, proof, input.chainId, input.account))
        return {public_key: String(publicKey.data), proof: String(proof)}
    }
    if (input.command === 'verify-qc') {
        const reader = new Reader(input.qc)
        const blockNum = reader.read(4).readUInt32LE()
        assert.equal(blockNum, input.state.block_num)
        const active = reader.proof()
        const hasPending = reader.byte()
        assert(hasPending === 0 || hasPending === 1)
        const pending = hasPending ? reader.proof() : null
        assert.equal(reader.offset, reader.data.length)
        assert.equal(Boolean(pending), Boolean(input.state.pending_finalizer_policy), 'Missing or extra pending QC proof')
        const digest = Buffer.from(input.state.finality_digest, 'hex')
        const chainId = Buffer.from(input.chainId, 'hex')
        const proofs = [verifyProof(active, input.state.active_finalizer_policy, chainId, digest)]
        if (pending) proofs.push(verifyProof(pending, input.state.pending_finalizer_policy, chainId, digest))
        return {blockNum, blockId: input.state.block_id, bytes: reader.data.length, proofs}
    }
    if (input.command === 'verify-votes') {
        const counts = {BLS: 0, ...emptyCounts()}
        let unavailable = 0
        const strengths = new Map()
        for (const evidence of input.votes) {
            const reader = new Reader(evidence.wire)
            assert.equal(reader.varuint(), 9)
            const blockId = reader.read(32).toString('hex')
            const strong = reader.byte()
            assert(strong === 0 || strong === 1)
            let key
            let algorithm, version
            const keySize = reader.varuint()
            if (keySize === 96) { algorithm = 'BLS'; key = reader.read(96) }
            else {
                assert.equal(keySize, 0)
                version = reader.varuint()
                const scheme = algorithms[version]
                assert(scheme, 'Unknown vote key type')
                algorithm = scheme.name
                key = reader.read(scheme.publicKeySize)
            }
            const signatureSize = reader.varuint()
            let signature
            if (algorithm === 'BLS') {
                assert.equal(signatureSize, 192)
                signature = reader.read(192)
            } else {
                assert.equal(signatureSize, 0)
                assert.equal(reader.varuint(), version)
                signature = reader.read(algorithms[version].signatureSize)
            }
            assert.equal(reader.offset, reader.data.length)
            const state = input.states[blockId]
            if (!state?.finality_digest || /^0+$/.test(state.finality_digest)) { unavailable++; continue }
            const members = [state.active_finalizer_policy, state.pending_finalizer_policy].filter(Boolean).flatMap((p) => p.finalizers)
            const member = members.find((m) => {
                if (algorithm === 'BLS' && m.public_key.startsWith('PUB_BLS_'))
                    return Buffer.from(m.public_key.slice(8), 'base64url').subarray(0, 96).equals(key)
                if (algorithm !== 'BLS' && m.public_key.startsWith('PUB_' + algorithm + '_'))
                    return Buffer.from(publicKeyBytes(algorithm, m.public_key)).equals(key)
                return false
            })
            assert(member, 'Vote key absent from the referenced policies')
            let message = Buffer.from(state.finality_digest, 'hex')
            if (!strong) message = Buffer.concat([message, Buffer.from('WEAK')])
            if (algorithm !== 'BLS') {
                verifyVote(algorithm, signature, key, Buffer.from(input.chainId, 'hex'), message)
            } else {
                assert(bls12_381.longSignatures.verify(blsSignature(signature), bls12_381.longSignatures.hash(message), blsPublic(member.public_key)),
                    'Independent BLS vote verification failed')
            }
            counts[algorithm]++
            const identity = key.toString('hex') + blockId
            if (strengths.has(identity)) assert.equal(strengths.get(identity), strong, 'A key emitted conflicting vote strengths for one block')
            strengths.set(identity, strong)
        }
        assert(Object.values(counts).every((count) => count > 0), 'Missing one or more vote schemes')
        return {counts, unavailable, checkedVoteIdentities: strengths.size}
    }
    return null
}

async function execute() {
    const accountResult = await transactionCommand()
    if (accountResult) return accountResult
    const consensus = await consensusCommand()
    if (consensus) return consensus
    const client = new APIClient({url: input.url, fetch: trackedFetch})
    if (input.command === 'account') {
        const account = await client.v1.chain.get_account(input.account)
        return {account: Serializer.objectify(account)}
    }
    if (input.command === 'consensus-info') {
        const info = await client.v1.chain.get_finalizer_info(input.blockId)
        return {info: Serializer.objectify(info)}
    }
    assert.equal(input.command, 'transact', 'Unknown driver command')
    validateEmptyContextFreeData(input.args)
    const key = PrivateKey.from(await encodedKey())
    const session = new Session({
        chain: {id: input.chainId, url: input.url},
        permissionLevel: input.permissionLevel,
        walletPlugin: new WalletPluginPrivateKey(key),
    }, {
        fetch: trackedFetch,
        allowModify: false,
        transactPlugins: [],
        awaitIrreversible: false,
        broadcastOptions: {retryTrx: false},
        expireSeconds: 120,
    })
    const result = await session.transact(input.args, {
        broadcast: input.broadcast !== false,
        allowModify: false,
        transactPlugins: [],
        awaitIrreversible: false,
        broadcastOptions: {retryTrx: false},
    })
    assert.equal(result.signatures.length, 1, 'Expected exactly one SDK signature')
    const digest = result.resolved.signingDigest
    assert(result.signatures[0].verifyDigest(digest, key.toPublic()), 'SDK signature did not verify locally')
    const transaction = Serializer.objectify(result.resolved.transaction)
    return {
        publicKey: String(key.toPublic()),
        digest: String(digest),
        transaction,
        transactionId: String(result.resolved.transaction.id),
        signatures: result.signatures.map(String),
        response: result.response,
        request: result.request.encode(),
    }
}

try {
    const result = await execute()
    process.stdout.write(JSON.stringify({ok: true, pid: process.pid, ...result, requests}) + '\n')
} catch (error) {
    process.stdout.write(JSON.stringify({ok: false, pid: process.pid, error: redact(error?.stack || error), requests}) + '\n')
    process.exitCode = 1
}
