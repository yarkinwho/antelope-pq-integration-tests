#!/usr/bin/env node
// Usage: node check_b64.mjs <wharfkit-root> <spring-util-binary>
// Print only fixed check descriptions, public sizes and counts. Never echo CLI output.
import {spawnSync} from 'node:child_process'
import {createHash} from 'node:crypto'
import {lstatSync, mkdtempSync, readFileSync, rmSync} from 'node:fs'
import {createRequire} from 'node:module'
import {tmpdir} from 'node:os'
import {join, resolve} from 'node:path'

const account = 'alice'
const chainId = '0123456789abcdef'.repeat(4)
const accountBytes = Buffer.alloc(8)
accountBytes.writeBigUInt64LE(0x345c850000000000n) // EOSIO name "alice"
const results = {}
let dir
let scheme = ''
let operation = 'Read WharfKit root and spring-util binary arguments'
let count = 0

function check(label, ok) {
    operation = label
    if (!ok) throw new Error(label)
    count++
}

function rejects(label, decode) {
    let rejected = false
    try {
        decode()
    } catch {
        rejected = true
    }
    check(label, rejected)
}

function checksum(raw, suffix) {
    return createHash('ripemd160').update(raw).update(suffix, 'ascii').digest().subarray(0, 4)
}

// Independent codecs make a shared SDK/CLI suffix or padding mistake observable.
function base58(raw, suffix) {
    const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    const bytes = Buffer.concat([raw, checksum(raw, suffix)])
    try {
        let text = ''
        for (let n = BigInt('0x' + bytes.toString('hex')); n > 0n; n /= 58n) {
            text = alphabet[Number(n % 58n)] + text
        }
        for (const byte of bytes) {
            if (byte) break
            text = '1' + text
        }
        return text
    } finally {
        bytes.fill(0)
    }
}

function decodeText(kind, text, expectedSize) {
    const prefix = kind + '_' + scheme + '_B64_'
    const suffix = scheme + (kind === 'POP' ? '_POP' : '')
    check(kind + ' has the correct header', text.startsWith(prefix))
    const payload = text.slice(prefix.length)
    check(kind + ' is unpadded base64url', /^[A-Za-z0-9_-]+$/.test(payload))
    const bytes = Buffer.from(payload, 'base64url')
    check(kind + ' is canonical and has the expected length',
        bytes.length === expectedSize + 4 && bytes.toString('base64url') === payload)
    const raw = bytes.subarray(0, expectedSize)
    check(kind + ' has the expected typed checksum', checksum(raw, suffix).equals(bytes.subarray(expectedSize)))
    return raw
}

function checkMalformed(kind, text, decode) {
    const header = kind + '_' + scheme + '_B64_'
    const data = Buffer.from(text.slice(header.length), 'base64url')
    data[data.length - 1] ^= 1
    rejects(kind + ' changed checksum rejected', () => decode(header + data.toString('base64url')))
    rejects(kind + ' padding rejected', () => decode(text + '='))
    rejects(kind + ' truncation rejected', () => decode(text.slice(0, -1)))
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
    if (data.length % 3 !== 0) {
        const alias = text.slice(0, -1) + alphabet[alphabet.indexOf(text.at(-1)) ^ 1]
        rejects(kind + ' unused trailing bits rejected', () => decode(alias))
    }
}

function exercise(sdk, utility, family, size, format, keySize, proofSize, primitive) {
    scheme = family.toUpperCase() + size
    const start = count
    const falcon = family === 'falcon'
    const sign = falcon ? sdk.signFalconFinalizerProof : sdk.signFinalizerProof
    const verify = falcon ? sdk.verifyFalconFinalizerProof : sdk.verifyFinalizerProof
    const pop = ['pop', '--chain-id', chainId, '--account', account]
    const domain = Buffer.from('Antelope-' + scheme.replace('FALCON', 'Falcon') + '-Finalizer-PoP-v1')
    const report = {format, public_key_bytes: keySize, proof_bytes: proofSize}

    function cli(args, input) {
        operation = 'Run spring-util ' + family + ' create ' + args[0] + (args.includes('--b64') ? ' --b64' : '')
        const result = spawnSync(utility, [family, 'create', ...args], {
            cwd: dir, encoding: 'utf8', input, timeout: 60000, killSignal: 'SIGKILL',
        })
        check(operation, !result.error && !result.signal && result.status === 0)
        const output = result.stdout + result.stderr
        check('No private key disclosure in command output',
            !output.includes('PVT_') && (!input || !output.includes(input.subarray(20, 40).toString())))
        const match = (args[0] === 'key' ? /^Public key: (\S+)\n$/ :
            /^Proof of Possession: (\S+)\nPublic key: (\S+)\n$/).exec(result.stdout)
        check('Exact CLI output labels and line order', Boolean(match))
        return {key: match.at(-1), proof: args[0] === 'pop' ? match[1] : undefined}
    }

    function verifyRaw(rawKey, rawProof) {
        operation = 'Independently verify the raw proof'
        const digest = createHash('sha256').update(Buffer.from(chainId, 'hex'))
            .update(accountBytes).update(rawKey).digest()
        const valid = falcon
            ? primitive.verify(rawProof, Buffer.concat([domain, digest]), rawKey)
            : primitive.verify(rawProof, digest, rawKey, {context: domain})
        check('Raw proof verifies independently against chain, account and key', valid)
    }

    function verifyText(text, publicKey) {
        operation = 'Decode CLI or WharfKit finalizer text'
        const rawKey = decodeText('PUB', text.key, keySize)
        const rawProof = decodeText('POP', text.proof, proofSize)
        check('Base64url public bytes match the full private-key-derived public key',
            rawKey.equals(publicKey.data.array))
        verifyRaw(rawKey, rawProof)
        operation = 'Round-trip with WharfKit finalizer helpers'
        const key = sdk.decodeFinalizerPublicKey(text.key)
        const decoded = sdk.decodeFinalizerProof(text.proof)
        check('WharfKit decodes both kinds', key.equals(publicKey) && decoded.type === scheme &&
            rawProof.equals(decoded.proof.array))
        check('WharfKit encodes identical public key and proof text',
            sdk.encodeFinalizerPublicKey(key) === text.key &&
            sdk.encodeFinalizerProof(decoded.type, decoded.proof) === text.proof)
        check('WharfKit verifies text and byte forms',
            verify(text.key, text.proof, chainId, account) && verify(key, decoded.proof, chainId, account))
        check('Proof is bound to chain and account', !verify(text.key, text.proof, chainId, 'bob') &&
            !verify(text.key, text.proof, 'ab'.repeat(32), account))
        check('Full and base64url keys select the same policy format',
            sdk.getPQFinalizerFormat([key, text.key]) === format)
        operation = 'Build WharfKit finalizer registration data'
        const registration = sdk.regfinkey(account, key, decoded.proof)
        check('Registration preserves both canonical fields', registration.finalizer_name === account &&
            registration.finalizer_key === text.key && registration.proof_of_possession === text.proof)
        check('Activation and deletion preserve the canonical public key',
            sdk.actfinkey(account, text.key).finalizer_key === text.key &&
            sdk.delfinkey(account, key).finalizer_key === text.key)
        report.public_key_text_length = text.key.length
        report.proof_text_length = text.proof.length
    }

    // Generate in both modes and sign the same key in both modes. PoPs are randomized.
    for (const b64 of [false, true]) {
        const file = join(dir, scheme + (b64 ? '-b64' : '-legacy') + '.key')
        const created = cli(['key', '--size', String(size), '-f', file, ...(b64 ? ['--b64'] : [])])
        const stat = lstatSync(file)
        check('CLI private file is regular and private', stat.isFile() && (stat.mode & 0o777) === 0o600)
        const original = readFileSync(file)
        let secret
        try {
            operation = 'Read the generated FC private key'
            secret = sdk.PrivateKey.from(original.toString('utf8').trim())
            check('Private file retains the default FC Base58 format',
                secret.type === scheme && original.toString('utf8') ===
                'PVT_' + scheme + '_' + base58(secret.data.array, scheme) + '\n')
            const publicKey = secret.toPublic()
            const legacyKey = 'PUB_' + scheme + '_' + base58(publicKey.data.array, scheme)
            const encodedKey = sdk.encodeFinalizerPublicKey(publicKey)
            check('Default transaction public key encoding is unchanged', String(publicKey) === legacyKey)
            check('create key selects the requested output', created.key === (b64 ? encodedKey : legacyKey))
            const legacy = cli([...pop, '-f', file])
            check('Default create pop returns an FC public key and a raw hex proof',
                legacy.key === legacyKey && /^[0-9a-f]+$/.test(legacy.proof) && legacy.proof.length === proofSize * 2)
            check('WharfKit accepts default CLI output', verify(legacy.key, legacy.proof, chainId, account))
            verifyRaw(publicKey.data.array, Buffer.from(legacy.proof, 'hex'))
            const encoded = cli([...pop, '-f', file, '--b64'])
            check('create pop --b64 preserves the public key', encoded.key === encodedKey)
            verifyText(encoded, publicKey)
            if (b64) {
                checkMalformed('PUB', encoded.key, sdk.decodeFinalizerPublicKey)
                checkMalformed('POP', encoded.proof, sdk.decodeFinalizerProof)
                rejects('An authority ID cannot be encoded as a finalizer key',
                    () => sdk.encodeFinalizerPublicKey(publicKey.toKeyId()))
                rejects('The generic public-key parser keeps its legacy format',
                    () => sdk.PublicKey.from(encoded.key))
                operation = 'Sign a WharfKit proof with the imported CLI key'
                const proof = sign(secret, chainId, account)
                verifyText({key: encodedKey, proof: sdk.encodeFinalizerProof(scheme, proof)}, publicKey)
            }
            const after = readFileSync(file)
            try {
                check('Neither output mode modifies the key file', after.equals(original))
            } finally {
                after.fill(0)
            }
        } finally {
            secret?.data.array.fill(0)
            original.fill(0)
            rmSync(file, {force: true})
        }
    }

    operation = 'Generate a WharfKit key for the CLI stdin path'
    const secret = sdk.PrivateKey.generate(scheme)
    const input = Buffer.from(String(secret) + '\n')
    try {
        const publicKey = secret.toPublic()
        verifyText(cli([...pop, '--b64'], input), publicKey)
    } finally {
        input.fill(0)
        secret.data.array.fill(0)
    }
    results[scheme] = {...report, legacy_formats: true, checks: count - start}
}

function cleanup() {
    if (dir) {
        rmSync(dir, {recursive: true, force: true})
        dir = undefined
    }
}

function run() {
    const [, , wharfkit, binary] = process.argv
    if (!wharfkit || !binary || process.argv.length !== 4) {
        throw new Error('Usage: node check_b64.mjs <wharfkit-root> <spring-util-binary>')
    }
    const utility = resolve(binary)
    operation = 'Load the built WharfKit Antelope package and noble primitives'
    const require = createRequire(resolve(wharfkit, 'packages/antelope/package.json'))
    const sdk = require('./lib/antelope.js')
    const {ml_dsa87, ml_dsa65} = require('@noble/post-quantum/ml-dsa.js')
    const {falcon1024padded, falcon512padded} = require('@noble/post-quantum/falcon.js')
    process.umask(0o077)
    operation = 'Create the private temporary directory'
    dir = mkdtempSync(join(tmpdir(), 'pq-election-cli-'))
    check('Temporary directory is owner-only', (lstatSync(dir).mode & 0o777) === 0o700)
    for (const signal of ['SIGHUP', 'SIGINT', 'SIGTERM']) {
        process.once(signal, () => {
            cleanup()
            process.exit(1)
        })
    }
    exercise(sdk, utility, 'mldsa', 87, 1, 2592, 4627, ml_dsa87)
    exercise(sdk, utility, 'falcon', 1024, 2, 1793, 1280, falcon1024padded)
    exercise(sdk, utility, 'mldsa', 65, 3, 1952, 3309, ml_dsa65)
    exercise(sdk, utility, 'falcon', 512, 4, 897, 666, falcon512padded)
}

let failure
try {
    run()
} catch {
    failure = {scheme, operation}
} finally {
    try {
        cleanup()
    } catch {
        failure = {scheme, operation: 'Remove private temporary directory'}
    }
}
process.stdout.write(JSON.stringify({
    status: failure ? 'failed' : 'passed', failure, checks: count, algorithms: results,
    private_test_material_removed: !dir,
}, null, 2) + '\n')
if (failure) process.exitCode = 1
