/** Offline comparison only. Run with Node.js on Linux using the local PQ builds.
 * Creates throwaway wallets, uses a private Unix socket and never broadcasts.
 * The expired fixture and the test adapter have no interactive approval UI. */
const assert = require('node:assert/strict')
const {spawn} = require('node:child_process')
const {mkdtempSync, mkdirSync, copyFileSync, existsSync, rmSync} = require('node:fs')
const {tmpdir} = require('node:os')
const {join, resolve} = require('node:path')
const workspace = resolve(process.env.ANTELOPE_REPOS_ROOT || resolve(__dirname, '../..'))
const wharfkit = resolve(process.env.WHARFKIT_ROOT || join(workspace, 'wharfkit'))
const spring = resolve(process.env.SPRING_SOURCE || join(workspace, 'spring'))
const springBuild = resolve(process.env.SPRING_BUILD || join(spring, 'build'))
const {request} = require('node:http')
const {once} = require('node:events')
const {setTimeout: delay} = require('node:timers/promises')
const {
    Session,
    PrivateKey,
    PublicKey,
    Signature,
    Serializer,
    Transaction,
    SignedTransaction,
    AbstractWalletPlugin,
    Authority,
    Name,
    SigningRequest,
} = require(join(wharfkit, 'packages/session/lib/session.js'))
const {WalletPluginPrivateKey} = require(
    join(wharfkit, 'packages/wallet-plugin-privatekey/lib/wallet-plugin-privatekey.js')
)
const binary = join(springBuild, 'programs/keosd/keosd')
assert(existsSync(binary), 'Build keosd or set SPRING_BUILD to a Spring build directory')
const chain = {id: '42'.repeat(32), url: 'http://127.0.0.1:1'}
const permissionLevel = 'alice@active'
const algs = ['K1', 'MLDSA65', 'MLDSA87', 'FALCON512', 'FALCON1024']
const enc = (object) => Serializer.encode({object}).array
// Synthetic transaction for size and interoperability checks only.
const tx = Transaction.from({
    expiration: '2026-01-01T00:00:00',
    ref_block_num: 1,
    ref_block_prefix: 2,
    actions: [
        {
            account: 'hello',
            name: 'hi',
            authorization: [{actor: 'alice', permission: 'active'}],
            data: '0102',
        },
    ],
})
const mkSession = (walletPlugin) =>
    new Session(
        {chain, permissionLevel, walletPlugin},
        {
            fetch: async () => {
                throw Error('unexpected network access')
            },
            allowModify: false,
            broadcast: false,
        }
    )
process.umask(0o077)
const root = mkdtempSync(join(tmpdir(), 'pq-check-'))
let socketPath, child
async function stop() {
    if (child && child.exitCode === null && !child.signalCode) {
        const done = once(child, 'exit')
        child.kill('SIGTERM')
        await done
    }
    child = null
}
async function start(name, previous) {
    const dir = join(root, name)
    mkdirSync(dir, {mode: 0o700})
    socketPath = join(dir, 'w.sock')
    if (previous) copyFileSync(join(root, previous, 'check.wallet'), join(dir, 'check.wallet'))
    child = spawn(
        binary,
        [
            '--data-dir',
            dir,
            '--config-dir',
            dir,
            '--wallet-dir',
            dir,
            '--unix-socket-path',
            socketPath,
            '--http-server-address',
            '',
        ],
        {cwd: dir, stdio: 'ignore'}
    )
    for (let i = 0; i < 120 && !existsSync(socketPath); i++) {
        if (child.exitCode !== null || child.signalCode)
            throw Error('keosd failed ' + child.exitCode + ' ' + child.signalCode)
        await delay(50)
    }
    assert(existsSync(socketPath))
}
function rpc(method, data) {
    return new Promise((res, rej) => {
        const body = JSON.stringify(data)
        const r = request(
            {
                socketPath,
                agent: false,
                path: '/v1/wallet/' + method,
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Content-Length': Buffer.byteLength(body),
                },
            },
            (resp) => {
                let text = ''
                resp.on('data', (b) => (text += b))
                resp.on('end', () => {
                    if (resp.statusCode >= 300) {
                        let code
                        try {
                            code = JSON.parse(text).error.name
                        } catch {}
                        return rej(Error(method + ' HTTP ' + resp.statusCode + ' ' + code))
                    }
                    try {
                        res(JSON.parse(text))
                    } catch {
                        rej(Error(method + ' returned invalid JSON'))
                    }
                })
            }
        )
        r.on('error', rej)
        r.setTimeout(10000, () => r.destroy(Error('timeout')))
        r.end(body)
    })
}
class TestWallet extends AbstractWalletPlugin {
    id = 'offline-probe'
    constructor(pub, expected = tx) {
        super()
        this.data = {keyRef: String(pub.type === 'K1' ? pub : pub.toKeyId())}
        this.publicKey = pub
        this.expected = expected
    }
    async sign(resolved, ctx) {
        assert.equal(String(ctx.chain.id), chain.id)
        assert.equal(String(resolved.chainId), chain.id)
        assert.equal(String(resolved.signer), permissionLevel)
        assert(resolved.transaction.equals(this.expected))
        const signed = await rpc('sign_transaction', [
            SignedTransaction.from(Serializer.objectify(resolved.transaction)),
            [String(this.publicKey)],
            chain.id,
        ])
        assert.equal(signed.signatures.length, 1)
        const signature = Signature.from(signed.signatures[0])
        assert(signature.verifyDigest(resolved.signingDigest, this.publicKey))
        assert(
            !signature.verifyDigest(this.expected.signingDigest('43'.repeat(32)), this.publicKey)
        )
        resolved.request.setCallback('https://example.invalid/callback', true)
        const callback = resolved.getCallback([signature])
        assert.equal(callback.payload.sig, String(signature))
        this.sizes = {
            binaryBytes: enc(signature).length,
            textChars: String(signature).length,
            callbackBytes: Buffer.byteLength(JSON.stringify(callback.payload)),
        }
        return {signatures: [signature]}
    }
}
async function main() {
    const out = {node: process.version, transport: 'Unix socket only', broadcast: false, rows: []}
    await start('first')
    const password = await rpc('create', 'check')
    const keys = []
    for (const alg of algs) {
        // Control case. Compare in memory only, never log serialized wallet data.
        const key = PrivateKey.generate(alg)
        const privateKeyPluginSerializesSecret = JSON.stringify(
            mkSession(new WalletPluginPrivateKey(key)).serialize()
        ).includes(String(key))
        assert(privateKeyPluginSerializesSecret)
        const pub = PublicKey.from(await rpc('create_key', ['check', alg]))
        keys.push(pub)
        assert.equal(pub.type, alg)
        if (alg !== 'K1') {
            const ref = pub.toKeyId()
            assert(
                pub.matches(ref) &&
                    !pub.equals(ref) &&
                    Authority.from({threshold: 1, keys: [{key: ref, weight: 1}]}).keyWeight(pub) ===
                        1
            )
        }
        const plugin = new TestWallet(pub)
        const session = mkSession(plugin)
        const serialized = session.serialize().walletPlugin.data
        assert.deepEqual(Object.keys(serialized), ['keyRef'])
        await session.signTransaction(tx)
        // A separate test of an initial rotation authorized by the old K1 key.
        // The full public key goes in the action. No contract execution is implied.
        const auth = Authority.from({threshold: 1, keys: [{key: pub, weight: 1}]})
        const data = Buffer.concat([
            ...['alice', 'active', 'owner'].map((n) => enc(Name.from(n))),
            enc(auth),
        ])
        const action = {
            account: 'eosio',
            name: 'updateauth',
            authorization: [{actor: 'alice', permission: 'active'}],
            data,
        }
        const req = SigningRequest.createSync({chainId: chain.id, broadcast: false, action})
        const rotation = Transaction.from({...Serializer.objectify(tx), actions: [action]})
        const [legacySignature] = await mkSession(
            new TestWallet(keys[0], rotation)
        ).signTransaction(rotation)
        assert(legacySignature.type === 'K1')
        const updateAuthChars = req.encode(false).length
        out.rows.push({
            alg,
            updateAuthChars,
            legacySignedUpdate: true,
            privateKeyPluginSerializesSecret,
            bridgeFields: Object.keys(serialized),
            ...plugin.sizes,
        })
    }
    await rpc('lock', 'check')
    await assert.rejects(
        mkSession(new TestWallet(keys[1])).signTransaction(tx),
        /wallet_missing_pub_key_exception/
    )
    out.lockedSigningRejected = true
    await stop()
    await start('restored', 'first')
    await rpc('open', 'check')
    await rpc('unlock', ['check', password])
    const available = await rpc('get_public_keys', {})
    for (const [i, pub] of keys.entries()) {
        const ref = pub.type === 'K1' ? pub : pub.toKeyId()
        const matches = available.map((k) => PublicKey.from(k)).filter((k) => k.matches(ref))
        assert(matches.length === 1 && matches[0].equals(pub))
        await mkSession(new TestWallet(matches[0])).signTransaction(tx)
        out.rows[i].restoredSigning = true
    }
    return out
}
main()
    .finally(async () => {
        await stop()
        rmSync(root, {recursive: true, force: true})
    })
    .then((out) => console.log(JSON.stringify(out, null, 2)))
    .catch((e) => {
        // Withhold exception text, which may contain sensitive input values.
        console.error(
            'Probe failed',
            e.code || e.name,
            String(e.stack)
                .split('\n')
                .filter((x) => x.trimStart().startsWith('at ') && x.includes(__filename))
                .slice(0, 2)
        )
        process.exitCode = 1
    })
