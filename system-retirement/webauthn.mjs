#!/usr/bin/env node
// Local test fixture matching Spring's mock::webauthn_private_key.
import {createHash} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {createRequire} from 'node:module'
import {resolve} from 'node:path'
import {parseArgs} from 'node:util'

function sha256(data) {
    return createHash('sha256').update(data).digest()
}

function sign() {
    const {values} = parseArgs({options: {wharfkit: {type: 'string'}}})
    const require = createRequire(resolve(values.wharfkit, 'packages/antelope/package.json'))
    const {ABIEncoder, PrivateKey, PublicKey, Signature} = require('./lib/antelope.js')
    const {privateKey, digest} = JSON.parse(readFileSync(0, 'utf8'))
    if (typeof privateKey !== 'string' || !privateKey.startsWith('PVT_R1_') ||
        typeof digest !== 'string' || !/^[0-9a-fA-F]{64}$/.test(digest)) {
        throw new Error()
    }

    const r1 = PrivateKey.from(privateKey)
    const rpId = 'mock.webauthn.invalid'
    const clientData = JSON.stringify({
        origin: 'https://' + rpId,
        type: 'webauthn.get',
        challenge: Buffer.from(digest, 'hex').toString('base64url'),
    })
    // User presence NONE and a zero sign counter, as in Spring's mock.
    const authData = Buffer.concat([sha256(rpId), Buffer.alloc(5)])
    const assertionDigest = sha256(Buffer.concat([authData, sha256(clientData)]))
    const compact = r1.signDigest(assertionDigest)

    const pub = new ABIEncoder()
    pub.writeArray(r1.toPublic().getCompressedKeyBytes())
    pub.writeByte(0)
    pub.writeString(rpId)
    const signature = new ABIEncoder()
    signature.writeArray(compact.data.array)
    signature.writeVaruint32(authData.length)
    signature.writeArray(authData)
    signature.writeString(clientData)

    return {
        key: PublicKey.from({type: 'WA', compressed: pub.getData()}).toString(),
        sig: Signature.from({type: 'WA', data: signature.getData()}).toString(),
        digest,
    }
}

try {
    process.stdout.write(JSON.stringify(sign()) + '\n')
} catch {
    // Never include private input or SDK diagnostics in the test log.
    process.stderr.write('Unable to create local WebAuthn test assertion.\n')
    process.exitCode = 1
}
