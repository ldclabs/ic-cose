import { createActor } from "./declarations/ic_cose_canister/index.js"
import { Ed25519KeyIdentity } from '@icp-sdk/core/identity'
import { HttpAgent } from '@icp-sdk/core/agent'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { EncryptedVetKey, DerivedPublicKey, TransportSecretKey, IbeCiphertext, IbeIdentity, IbeSeed } from '@icp-sdk/vetkeys'

const isLocal = process.env.DFX_NETWORK !== 'ic'
const apiHost = isLocal ? 'http://127.0.0.1:4943' : 'https://icp-api.io'
const localTestSeed = '5b3770cbfd16d3ac610cc3cda0bc292a448f2c78d6634de6ee280df0a65e4c04'

async function main() {
  const seedHex = process.env.VETKEYS_SEED_HEX ?? (isLocal ? localTestSeed : '')
  if (!/^[0-9a-f]{64}$/i.test(seedHex)) {
    throw new Error('Set VETKEYS_SEED_HEX to a 32-byte Ed25519 seed encoded as hex')
  }
  const identity = Ed25519KeyIdentity.generate(Buffer.from(seedHex, 'hex'))
  console.log('Principal:', identity.getPrincipal().toText())
  const canisterId = process.env.CANISTER_ID_IC_COSE_CANISTER ?? (isLocal
    ? execFileSync('dfx', ['canister', 'id', 'ic_cose_canister', '--network', 'local'], { encoding: 'utf8' }).trim()
    : '53cyg-yyaaa-aaaap-ahpua-cai')
  const agent = HttpAgent.createSync({
    identity,
    host: apiHost,
  })
  if (isLocal) await agent.fetchRootKey()
  const actor = createActor(canisterId, {
    agent,
  })

  const keyId = new Uint8Array([0, 1, 2, 3])
  const myPath = {
    'ns': process.env.VETKEYS_NAMESPACE ?? '_',
    'key': keyId,
    'subject': [],
    'version': 1,
    'user_owned': true,
  }

  const pubkey = await actor.vetkd_public_key(myPath)
  if ('Err' in pubkey) throw new Error(pubkey.Err)
  console.log("Public Key:", Buffer.from(pubkey.Ok).toString('hex'))

  const transportKey = TransportSecretKey.random()
  const encryptedKey = await actor.vetkd_encrypted_key(myPath, transportKey.publicKeyBytes())
  if ('Err' in encryptedKey) throw new Error(encryptedKey.Err)
  console.log("Encrypted Key:", Buffer.from(encryptedKey.Ok).toString('hex'))

  const dpk = DerivedPublicKey.deserialize(pubkey.Ok)
  const vk = EncryptedVetKey.deserialize(encryptedKey.Ok).decryptAndVerify(
    transportKey,
    dpk,
    keyId,
  )

  // IBE (Identity Based Encryption)
  const seed = IbeSeed.random()
  const id = IbeIdentity.fromBytes(keyId)
  const msg = Buffer.from("Hello, LDC Labs!")

  // Encrypt the message using the derived public key (dpk) and the identity (id)
  const cipherObj = IbeCiphertext.encrypt(dpk, id, msg, seed)
  const data = cipherObj.serialize()
  console.log("Ciphertext:", Buffer.from(data).toString('hex'))

  // Decrypt the message using the vetkey (vk)
  const cipherObj2 = IbeCiphertext.deserialize(data)
  const decryptedMsg = cipherObj2.decrypt(vk)
  console.log("Decrypted Message:", Buffer.from(decryptedMsg).toString())
  assert.equal(Buffer.from(decryptedMsg).toString(), "Hello, LDC Labs!")
}

main().catch((err) => {
  console.error("Error in main:", err)
  process.exit(1)
})
