# NEAR Recovery Registry

Commit today, from any key `K`, to a hidden recovery key `R`. If `K`'s
cryptography breaks later (quantum or classical), the commitment, signed while
only the owner held `K`, still identifies the true owner.

> Requires protocol 2.14 (v87: `0u` accounts, `ml_dsa_verify`). Testnet first.

## How it works

Each key `K` has exactly one registry account, a `0u` (NEP-655) account derived from the **v0** init:

```
id(K) = 0u...( UniversalStateInit::V1 { code: AccountId("v0.recover"), data: {"k": sha3_512(K)}, access_keys: {} } )
preimage(key) = "<scheme>:" ‖ raw key bytes
commitment(R) = "<scheme>:<hash>:" ‖ hex(hash(preimage(R)))   e.g. ml-dsa-65:sha3-512:…
```

- **register:** `K` signs the commitment to `R`, and anyone can submit it. It's stored with `registered_at = block height`.
- **update:** the committed `R` signs a new commitment, and `updated_at` records the block height. `K` can never change anything.
- **recover:** reveal `R`. No signature is needed, because R's authority is exercised by whoever consumes the record. It emits an event with `R` and freezes the instance in a **revealed state**. For 182 days the commitment and `revealed_at` stay readable from state, and nothing can change, re-register or reveal again.
- **sweep:** after the 182 days, anyone can delete the account, and its balance goes to the caller. Only then can `K` register again.

The design has no cross-contract calls, no storage deposit (zero-balance accounts), and spreads across shards automatically.

## Schemes

Keys and signatures are passed as `"<scheme>:<base64>"`.

The commitment names R's scheme **in clear**, and a reveal must be a key of exactly that scheme with that scheme's key length. A hash preimage attack therefore can't substitute a weaker scheme, for example downgrading ML-DSA-65 to ML-DSA-44. The forged preimage would have to be a key of the committed scheme whose secret key the attacker holds. Revealing the scheme leaks R's algorithm, but not R itself.

- **Verified on-chain:** `ed25519`, `secp256k1`, `ml-dsa-65`. These are the schemes `K` can use and `R` can sign with in update and upgrade.
- **Canonical:** new commitments must name a scheme from the table below, so a misspelling fails at registration rather than at reveal.
- **Custom:** with `custom: true`, a commitment may name any scheme `[a-z0-9-]{1,32}`, for example `seed`. This isn't recommended: nothing checks the name, consumers may not recognize it, and `recover` publishes the preimage. Revealing a seed would give away every key derived from it.

| Scheme | Public key (bytes) |
|---|---|
| `ed25519` / `secp256k1` / `ml-dsa-65` | 32 / 64 / 1952 |
| `ml-dsa-44` / `ml-dsa-87` | 1312 / 2592 |
| `slh-dsa-{sha2,shake}-128s` / `slh-dsa-{sha2,shake}-256s` | 32 / 64 |
| `fn-dsa-512` / `fn-dsa-1024` | 897 / 1793 |
| `lms` (HSS, RFC 8554) | 52 or 60 |
| `xmss` / `xmssmt` (RFC 8391) | 52 or 68 |

## Hashes

Commitments name their hash function, and each entry stores it. Every version verifies a reveal with the hash the stored commitment names, so an instance can skip versions and still migrate in a single rotation.

- v0 accepts `sha3-512`, the strongest hash NEAR provides as a host function.
- A version that adds a new hash must keep verifying every hash any earlier version knew. It may stop accepting *new* commitments under a broken one.
- With `custom: true`, a commitment may name any hash `[a-z0-9-]{1,32}` with a 16 to 128 byte digest. It can't be revealed, updated or recovered until a later version implements that hash and the instance upgrades to it. Its name is a promise that a future implementation must keep.
- `k = sha3_512(K)` in the init is fixed forever, because it's part of every canonical account ID. That ID itself is SHA3-256 of the init, which the protocol fixes.

The property that matters here is preimage resistance. Collision resistance doesn't, because a collision only helps whoever makes the commitment. The wallet formats keep the hashes their standards prescribe. Those hashes are only checked when the call is made, so a later version can disable a format whose hash breaks.

## Signed messages

The message is `NEAR recovery: <action> <0u account> commitment <scheme>:<hash>:<hex>`, where `<action>` is `register on v<N>`, `update` or `upgrade to v<N>`.
The message names the instance account, which binds it to `K` and to this registry. The optional `format` field says how a wallet wrapped the message before signing:

| `format` | Wallets | Schemes | Signed bytes |
|---|---|---|---|
| `nep413` (default) | NEAR | all | NEP-413 payload, `recipient: "recover"`, requires `nonce` |
| `eip191` | Ethereum (`personal_sign`) | `secp256k1` | `keccak256("\x19Ethereum Signed Message:\n" ‖ len ‖ msg)`, signature `r ‖ s ‖ v` |
| `bitcoin` | Bitcoin (BIP-137 signed message) | `secp256k1` | `sha256d("\x18Bitcoin Signed Message:\n" ‖ len ‖ msg)`, signature `header ‖ r ‖ s` |
| `raw` | Solana (`signMessage`) for `ed25519`; any tool that signs plain bytes for `ml-dsa-65` | `ed25519`, `ml-dsa-65` | the message itself |

A signature made for one format doesn't verify under another. Bitcoin Taproot (BIP-322, Schnorr) isn't supported, because NEAR has no host function for Schnorr verification.

## Versions

- `recover` is a DAO-controlled top-level account. Each version is an immutable, keyless `v<N>.recover` that publishes its code as a global contract.
- `upgrade(N, auth)` makes the instance switch its own code to `v<N>.recover` and call the new version's `migrate` in the **same receipt**. If `migrate` fails, the switch is rolled back. Every upgrade is authorized, and checked twice. The **current version** checks everything it can before switching, so whoever publishes a later version, including someone holding stolen DAO keys, can't move instances to it. The **new version** verifies the rest:
  - An empty instance registers there, signed by `K` for `register on v<N>`. New users join any version in one transaction, `[init(v0), upgrade(N, register)]`, and nobody else can choose the version for someone else's key.
  - A registered instance rotates there, signed by `R` for `upgrade to v<N>`. Schemes that only later versions can verify are therefore usable, and revealing `R` always comes with a fresh commitment.
  - Revealed instances can't upgrade. A scheme or hash the current version doesn't know is checked only by the new version, so such instances still depend on that version being honest.
- **Lock:** once the DAO stops publishing versions, the set of versions is final. DAO keys can be broken too.

## Rules for consumers

1. Derive `id(K)` yourself. Never trust another account just because its data contains `k = sha3_512(K)`: anyone can create one with their own access keys.
2. Trust only entries whose `registered_at` predates the break.
3. The first `recover` for `K` is final. During the 182-day window it can be proven from state: `get` returns the commitment and `revealed_at`, and the claimed `R` must hash to that commitment. After `sweep` it's in the `recover` event. A re-registration after the sweep is always later.

`recover` retires `K`: anything still controlled only by `K` afterwards is unprotected.

## Future work

- A ZK proof of knowing `R` instead of revealing it, to stop mempool front-running of update and upgrade when `R` is an ECC key.
- On-chain verification of the commit-only schemes, in later versions.

## Build and test

```sh
cd contract
cargo near build non-reproducible-wasm --no-abi --out-dir ../target/near/v0                     # Rust 1.86
RECOVER_VERSION=1 cargo near build non-reproducible-wasm --no-abi --features test-hash --out-dir ../target/near/v1   # test v1
(cd ../../nearcore && cargo build -p neard --features sandbox --profile dev-release)
(cd ../e2e && cargo test -- --nocapture)
```
