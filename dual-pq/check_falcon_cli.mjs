#!/usr/bin/env node
// Exercise the built CLI and SDK directly. Never print child output or key material.
import {spawnSync} from 'node:child_process'
import {lstatSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync} from 'node:fs'
import {createRequire} from 'node:module'
import {tmpdir} from 'node:os'
import {join, resolve} from 'node:path'
import {parseArgs} from 'node:util'

const checks = []
let operation = 'Read command arguments'
let dir

function check(name, success) {
    operation = name
    if (!success) throw new Error(name)
    checks.push(name)
}

function run() {
    const {values} = parseArgs({options: {build: {type: 'string'}, wharfkit: {type: 'string'}}})
    if (!values.build || !values.wharfkit) throw new Error('Both arguments are required')
    const utility = resolve(values.build, 'programs/spring-util/spring-util')
    operation = 'Load built WharfKit'
    const require = createRequire(resolve(values.wharfkit, 'packages/antelope/package.json'))
    const {Falcon1024, signFalconFinalizerProof, verifyFalconFinalizerProof} = require('./lib/antelope.js')
    const chainId = '0123456789abcdef'.repeat(4)
    const account = 'alice'
    const pop = ['pop', '--account', account, '--chain-id', chainId]
    operation = 'Create private test directory'
    dir = mkdtempSync(join(tmpdir(), 'falcon-cli-'))
    const keyFile = join(dir, 'native.key')
    const sdkFile = join(dir, 'sdk.key')
    const publicKey = (out) => /^Public key: (PUB_FALCON1024_[1-9A-HJ-NP-Za-km-z]+)$/m.exec(out)?.[1]

    function cli(label, args, input = '', expectSuccess = true) {
        operation = label
        const result = spawnSync(utility, ['falcon', 'create', ...args], {
            input, cwd: dir, encoding: 'utf8', timeout: 60000,
        })
        if (result.error || result.signal || result.status === null) throw new Error(label)
        const output = result.stdout + result.stderr
        if (output.includes('PVT_') || (input.length > 100 && output.includes(input.slice(20, 100)))) {
            operation = 'Prevent private key disclosure in CLI output'
            throw new Error(operation)
        }
        check(label, expectSuccess ? result.status === 0 :
            result.status !== 0 && !publicKey(output) && !output.includes('Proof of Possession:'))
        return result.stdout
    }

    function verify(label, output, expectedKey) {
        const proof = /^Proof of Possession: ([0-9a-fA-F]{2560})$/m.exec(output)?.[1]
        check(label + ' public key matches', publicKey(output) === expectedKey)
        check(label + ' padded proof verifies', proof && verifyFalconFinalizerProof(expectedKey, proof, chainId, account))
        check(label + ' account replay rejected', !verifyFalconFinalizerProof(expectedKey, proof, chainId, 'bob'))
        check(label + ' chain replay rejected', !verifyFalconFinalizerProof(expectedKey, proof, 'ab'.repeat(32), account))
    }

    // A restrictive inherited umask could otherwise conceal an insecure open mode.
    const originalMask = process.umask(0o022)
    let created
    try {
        created = cli('CLI key generation', ['key', '-f', keyFile])
    } finally {
        process.umask(originalMask)
    }
    const stat = lstatSync(keyFile)
    check('CLI key file is regular and mode 0600', stat.isFile() && (stat.mode & 0o777) === 0o600)
    const original = readFileSync(keyFile, 'utf8')
    check('CLI key file contains a single encoded private key', /^PVT_FALCON1024_[1-9A-HJ-NP-Za-km-z]+\n$/.test(original))
    const nativeKey = publicKey(created)
    check('WharfKit derives the CLI public key', nativeKey && Falcon1024.getPublicKey(original.trim()) === nativeKey)
    cli('Existing key cannot be overwritten', ['key', '-f', keyFile], '', false)
    const link = join(dir, 'link.key')
    symlinkSync(keyFile, link)
    cli('Key generation refuses symlinks', ['key', '-f', link], '', false)
    check('Original key remains intact', readFileSync(keyFile, 'utf8') === original)
    verify('CLI key', cli('CLI signs from file', [...pop, '-f', keyFile]), nativeKey)
    operation = 'Sign in WharfKit using the CLI key'
    const sdkProof = signFalconFinalizerProof(original.trim(), chainId, account)
    check('WharfKit signs with imported CLI key', verifyFalconFinalizerProof(nativeKey, sdkProof, chainId, account))

    operation = 'Generate WharfKit key'
    const sdk = Falcon1024.generate()
    const input = sdk.privateKey + '\n'
    writeFileSync(sdkFile, input, {mode: 0o600, flag: 'wx'})
    verify('SDK key via stdin', cli('CLI imports SDK key from stdin', pop, input), sdk.publicKey)
    verify('SDK key via file', cli('CLI imports SDK key from file', [...pop, '-f', sdkFile]), sdk.publicKey)
    const corrupt = sdk.privateKey.slice(0, -1) + (sdk.privateKey.endsWith('1') ? '2' : '1')
    cli('Invalid key checksum rejected', pop, corrupt + '\n', false)
    cli('Truncated private key rejected', pop, sdk.privateKey.slice(0, 32) + '\n', false)
    cli('Invalid Base58 rejected', pop, 'PVT_FALCON1024_0!\n', false)
    cli('Multiple private keys rejected', pop, input + original, false)
}

let failed
try {
    run()
} catch {
    failed = operation
} finally {
    try {
        if (dir) rmSync(dir, {recursive: true, force: true})
    } catch {
        failed = 'Remove temporary key material'
    }
}
process.stdout.write(JSON.stringify({status: failed ? 'failed' : 'passed', failed, checks}, null, 2) + '\n')
if (failed) process.exitCode = 1
