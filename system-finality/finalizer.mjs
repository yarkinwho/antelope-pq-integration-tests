import {createRequire} from 'node:module'
import {readFileSync} from 'node:fs'
import {resolve} from 'node:path'

const require = createRequire(resolve(process.argv[2], 'packages/antelope/package.json'))
const sdk = require('./lib/antelope.js')
const input = JSON.parse(readFileSync(0, 'utf8'))
const {action, account, key, proof, current, target, members} = input
if (action === 'setfinalgo') {
    const digest = sdk.finalizerPolicyDigest(current, target, members)
    process.stdout.write(JSON.stringify(sdk.setfinalgo(target, digest)))
} else if (['regfinkey', 'actfinkey', 'delfinkey'].includes(action)) {
    process.stdout.write(JSON.stringify(sdk[action](account, key, proof)))
} else {
    throw new Error('Unknown finalizer action')
}
