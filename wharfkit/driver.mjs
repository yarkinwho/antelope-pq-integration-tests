#!/usr/bin/env node
// Each invocation is a fresh SDK process. Private inputs arrive on stdin or
// through the runner's private seed backup; stdout contains public evidence.
import assert from 'node:assert/strict'
import {createRequire} from 'node:module'
import {readFile, writeFile} from 'node:fs/promises'
import {resolve} from 'node:path'

const wharfkitIndex = process.argv.indexOf('--wharfkit')
assert(wharfkitIndex > 0, '--wharfkit is required')
const wharfkit = resolve(process.argv[wharfkitIndex + 1])
const require = createRequire(`${wharfkit}/packages/wallet-plugin-privatekey/package.json`)
const {
    APIClient, Bytes, Checksum256, PrivateKey, PublicKey, Serializer, Session,
    Signature, Transaction,
} = require('@wharfkit/session')
const {WalletPluginPrivateKey} = require('./lib/wallet-plugin-privatekey.js')

let source = ''
for await (const chunk of process.stdin) source += chunk
const input = JSON.parse(source)
const secrets = []
const requests = []
const redact = (value) => {
    let result = String(value)
    for (const secret of secrets) result = result.split(secret).join('[REDACTED]')
    return result.replace(/PVT_[A-Z0-9]+_[1-9A-HJ-NP-Za-km-z]+|\b(?:PW)?5[HJK][1-9A-HJ-NP-Za-km-z]{49}\b/g,
        '[REDACTED PRIVATE KEY]')
}

async function keyForInput() {
    let value = input.privateKey
    if (input.backup) {
        const backup = JSON.parse(await readFile(input.backup, 'utf8'))
        secrets.push(...Object.values(backup))
        value = backup[input.key || 'active']
    }
    assert.equal(typeof value, 'string', 'A private key is required')
    secrets.push(value)
    return PrivateKey.from(value)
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

function rejects(check) {
    try {
        return check() === false
    } catch {
        return true
    }
}

function validateEmptyContextFreeData(value) {
    assert(!value?.context_free_actions?.length, 'Context-free actions are outside this test')
    assert(!value?.transaction?.context_free_actions?.length, 'Context-free actions are outside this test')
    assert(!value?.context_free_data?.length, 'Non-empty context-free data is outside this test')
    assert(!value?.transaction?.context_free_data?.length, 'Non-empty context-free data is outside this test')
}

async function execute() {
    if (input.command === 'generate') {
        const keys = Object.fromEntries(['owner', 'active', 'rotated'].map(
            (name) => [name, PrivateKey.generate('MLDSA87')]
        ))
        const backup = Object.fromEntries(Object.entries(keys).map(([name, key]) => [name, String(key)]))
        secrets.push(...Object.values(backup))
        await writeFile(input.backup, JSON.stringify(backup) + '\n', {mode: 0o600, flag: 'wx'})
        const digest = Checksum256.hash(Bytes.from('WharfKit PQ interoperability', 'utf8'))
        const wrongDigest = Checksum256.hash(Bytes.from('different message', 'utf8'))
        const signature = keys.active.signDigest(digest)
        const corruptedBytes = new Uint8Array(signature.data.array)
        corruptedBytes[corruptedBytes.length - 1] ^= 1
        const corrupted = new Signature(signature.type, Bytes.from(corruptedBytes))
        const checks = {
            validSignature: signature.verifyDigest(digest, keys.active.toPublic()),
            validRecovery: signature.recoverDigest(digest).equals(keys.active.toPublic()),
            wrongDigestRejected: rejects(() => signature.verifyDigest(wrongDigest, keys.active.toPublic())),
            wrongKeyRejected: rejects(() => signature.verifyDigest(digest, keys.owner.toPublic())),
            corruptedSignatureRejected: rejects(() => corrupted.verifyDigest(digest, keys.active.toPublic())),
            corruptedRecoveryRejected: rejects(() => corrupted.recoverDigest(digest)),
        }
        assert(Object.values(checks).every(Boolean), 'Local PQ signature validation failed')
        return {
            publicKeys: Object.fromEntries(Object.entries(keys).map(([name, key]) => [name, String(key.toPublic())])),
            checks,
            digest: String(digest),
            signature: String(signature),
        }
    }

    if (input.command === 'derive') {
        const key = await keyForInput()
        return {publicKey: String(key.toPublic())}
    }

    if (input.command === 'verify') {
        validateEmptyContextFreeData(input.transaction)
        const transaction = Transaction.from(input.transaction)
        const digest = transaction.signingDigest(input.chainId)
        const signature = Signature.from(input.signature)
        const publicKey = PublicKey.from(input.publicKey)
        assert(signature.verifyDigest(digest, publicKey), 'External signature did not verify in JavaScript')
        assert(signature.recoverDigest(digest).equals(publicKey), 'External signature recovered a different key')
        return {verified: true, recoveredPublicKey: String(publicKey), digest: String(digest)}
    }

    const client = new APIClient({url: input.url, fetch: trackedFetch})
    if (input.command === 'account') {
        const account = await client.v1.chain.get_account(input.account)
        return {account: Serializer.objectify(account)}
    }

    assert.equal(input.command, 'transact', 'Unknown driver command')
    validateEmptyContextFreeData(input.args)
    const key = await keyForInput()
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
