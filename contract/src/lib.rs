//! Recovery commitment registry.
//!
//! Every registered key `K` has exactly one instance: the `0u` account derived
//! from the v0 init `{code: v0.recover, data: {"k": sha3_512(K)}, access_keys: {}}`.
//! The instance stores at most one entry: a commitment
//! `<scheme>:<hash>:<hex>` to a recovery key `R`, the block heights of the
//! original registration and of the last change, and the time of the reveal.
//!
//! A key's preimage is `"<scheme>:" ‖ raw key bytes`. Keys and signatures travel
//! as `"<scheme>:<base64>"`. The commitment names `R`'s scheme in clear, so a
//! reveal must be a key of exactly that scheme: a hash preimage attack cannot
//! substitute a weaker scheme. It also names its hash function (see [`HASHES`]),
//! so any later version can verify a reveal.
//!
//! Signatures cover `NEAR recovery: <action> <this account> commitment <commitment>`
//! in one of the [`Format`]s; NEP-413 (`recipient = "recover"`) by default. The
//! message names the instance account, which binds it to `K` and this registry.
//!
//! Versions are immutable global contracts at `v<N>.recover`. An instance moves
//! to a newer version via [`Registry::upgrade`], which switches code and calls
//! `migrate` of the new version in the same receipt. Every upgrade is
//! authorized: an empty instance registers there (signed by `K`), a registered
//! one rotates its commitment (signed by `R`). The current version checks all
//! it can before switching, so a version published later cannot take over an
//! instance without its owner; the new version verifies the rest.

use near_sdk::base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use near_sdk::serde_json::json;
use near_sdk::{
    AccountId, Gas, GasWeight, NearToken, Promise, borsh, env, json_types::Base64VecU8, near,
    require,
};

const REGISTRY: &str = "recover";
/// Version of this build, set with `RECOVER_VERSION` at compile time.
const VERSION: u32 = match option_env!("RECOVER_VERSION") {
    Some(v) => parse_u32(v),
    None => 0,
};

/// NEP-413 off-chain message prefix tag (NEP-461): `2^31 + 413`.
const NEP413_TAG: u32 = (1 << 31) + 413;

/// Entry: borsh `(scheme, hash name, digest, registered_at, updated_at, revealed_at)`.
const ENTRY: &[u8] = b"c";

/// How long a recovered instance keeps its record before anyone may sweep it:
/// 182 days (26 weeks), by block timestamp.
const REVEAL_WINDOW_SECS: u64 = 182 * 24 * 60 * 60;

/// Known hash functions for commitments: name and digest length. Every version
/// must keep every hash any version ever knew, so stored commitments stay
/// revealable; it may stop accepting new commitments under a broken one.
/// A `custom` commitment may name any other hash; it can only be revealed
/// once a later version implements that hash.
#[cfg(not(feature = "test-hash"))]
const HASHES: &[(&str, usize)] = &[("sha3-512", 64)];
/// Test builds add SHA3-384 to exercise rotating into another hash.
#[cfg(feature = "test-hash")]
const HASHES: &[(&str, usize)] = &[("sha3-512", 64), ("sha3-384", 48)];
/// Hash of `K` in the init data. Fixed: it is part of every canonical account id.
const KEY_HASH: &str = "sha3-512";

/// Canonical schemes: name, accepted public key lengths, and signature length
/// if this version verifies the scheme on-chain. New commitments must use one
/// of these unless `custom` is set.
const SCHEMES: &[(&str, &[usize], Option<usize>)] = &[
    ("ed25519", &[32], Some(64)),
    ("secp256k1", &[64], Some(65)),
    ("ml-dsa-65", &[1952], Some(3309)),
    ("ml-dsa-44", &[1312], None),
    ("ml-dsa-87", &[2592], None),
    ("slh-dsa-sha2-128s", &[32], None),
    ("slh-dsa-shake-128s", &[32], None),
    ("slh-dsa-sha2-256s", &[64], None),
    ("slh-dsa-shake-256s", &[64], None),
    ("fn-dsa-512", &[897], None),
    ("fn-dsa-1024", &[1793], None),
    // HSS/LMS (RFC 8554, SP 800-208): u32 levels ‖ LMS public key, n = 24 | 32.
    ("lms", &[52, 60], None),
    // XMSS / XMSS^MT (RFC 8391, SP 800-208): u32 OID ‖ root ‖ seed, n = 24 | 32.
    ("xmss", &[52, 68], None),
    ("xmssmt", &[52, 68], None),
];
/// Bounds for any scheme or hash name `[a-z0-9-]{1,32}`, revealed key (≤ 8 KiB)
/// and the digest of a custom hash.
const MAX_NAME_LEN: usize = 32;
const MAX_KEY_LEN: usize = 8192;
const CUSTOM_DIGEST_LEN: std::ops::RangeInclusive<usize> = 16..=128;

#[near(serializers = [json])]
pub struct Entry {
    /// `<scheme>:<hash>:<hex>` of `R`'s preimage.
    pub commitment: String,
    /// Block height of the original registration, kept across updates.
    pub registered_at: u64,
    /// Block height of the last change to the commitment: the registration,
    /// an update or an upgrade.
    pub updated_at: u64,
    /// Unix time (seconds) of `recover`, if recovered. The instance is then
    /// frozen and can be swept [`REVEAL_WINDOW_SECS`] later.
    pub revealed_at: Option<u64>,
}

/// First commitment, signed by the key `K` this account is bound to.
#[near(serializers = [json])]
pub struct Registration {
    pub key: String,
    pub commitment: String,
    pub signature: String,
    /// Required for NEP-413 only.
    pub nonce: Option<Base64VecU8>,
    pub format: Option<Format>,
    /// Allows a commitment to a scheme outside [`SCHEMES`] or a hash outside
    /// [`HASHES`]. Not recommended: nothing checks the names, consumers may not
    /// recognize them, and an unknown hash cannot be revealed until a later
    /// version implements it.
    pub custom: Option<bool>,
}

/// Rotation to a new commitment, signed by the currently committed key `R`.
#[near(serializers = [json])]
pub struct Rotation {
    pub revealed: String,
    pub commitment: String,
    pub signature: String,
    /// Required for NEP-413 only.
    pub nonce: Option<Base64VecU8>,
    pub format: Option<Format>,
    /// See [`Registration::custom`].
    pub custom: Option<bool>,
}

/// How the message is wrapped before signing, so existing wallets can sign it.
#[near(serializers = [json])]
#[serde(rename_all = "snake_case")]
#[derive(Clone, Copy, Default, PartialEq)]
pub enum Format {
    /// NEP-413 `signMessage`: NEAR wallets. Any scheme.
    #[default]
    Nep413,
    /// EIP-191 `personal_sign`: Ethereum wallets. secp256k1, signature `r ‖ s ‖ v`.
    Eip191,
    /// "Bitcoin Signed Message" (BIP-137): Bitcoin wallets. secp256k1, signature
    /// `header ‖ r ‖ s` as wallets output it.
    Bitcoin,
    /// The message itself, e.g. Solana `signMessage`. ed25519 and ml-dsa-65.
    Raw,
}

/// What authorizes an upgrade: registering in the new version, or rotating there.
#[near(serializers = [json])]
#[serde(rename_all = "snake_case")]
pub enum Auth {
    Register(Registration),
    Rotate(Rotation),
}

#[near(contract_state)]
#[derive(Default)]
pub struct Registry {}

#[near]
impl Registry {
    /// Stores the first commitment. Signed by `key`, the key this account is bound to.
    pub fn register(
        key: String,
        commitment: String,
        signature: String,
        nonce: Option<Base64VecU8>,
        format: Option<Format>,
        custom: Option<bool>,
    ) {
        register_key(Registration {
            key,
            commitment,
            signature,
            nonce,
            format,
            custom,
        });
    }

    /// Replaces the commitment. Signed by the currently committed key.
    pub fn update(
        revealed: String,
        commitment: String,
        signature: String,
        nonce: Option<Base64VecU8>,
        format: Option<Format>,
        custom: Option<bool>,
    ) {
        rotate(
            Rotation {
                revealed,
                commitment,
                signature,
                nonce,
                format,
                custom,
            },
            "update",
        );
    }

    /// Reveals the committed key and freezes the instance: the record stays
    /// readable for [`REVEAL_WINDOW_SECS`], then anyone may [`Self::sweep`] it.
    /// Knowing the preimage is enough: the recovery key's authority is exercised
    /// by whoever consumes the record. The key itself is only in the event, so
    /// the account stays within the zero-balance limit.
    pub fn recover(revealed: String) {
        let (key, (commitment, registered_at, updated_at, _)) = reveal(&revealed);
        let revealed_at = env::block_timestamp() / 1_000_000_000;
        env::log_str(&format!(
            r#"EVENT_JSON:{{"standard":"recover","version":"1.0.0","event":"recover","data":{{"revealed":"{}","commitment":"{commitment}","registered_at":{registered_at},"updated_at":{updated_at},"revealed_at":{revealed_at}}}}}"#,
            key.canonical(),
        ));
        write_entry(&commitment, registered_at, updated_at, Some(revealed_at));
    }

    /// Deletes a recovered instance once its reveal window has passed, sending
    /// its balance to the caller. Anyone may call it.
    pub fn sweep() -> Promise {
        let revealed_at = read_entry()
            .and_then(|e| e.3)
            .unwrap_or_else(|| env::panic_str("not recovered"));
        require!(
            env::block_timestamp() / 1_000_000_000 >= revealed_at + REVEAL_WINDOW_SECS,
            "reveal window has not ended"
        );
        Promise::new(env::current_account_id()).delete_account(env::predecessor_account_id())
    }

    /// Switches this instance to `v<version>.recover` and calls its `migrate`
    /// in the same receipt. If `migrate` fails, the code switch is rolled back.
    ///
    /// This version first checks the authorization as far as it can, so that
    /// whoever publishes a later version cannot move instances to it without
    /// their owners: a registration needs an empty instance and, if this
    /// version can verify `K`'s scheme, `K`'s signature; a rotation needs an
    /// unrevealed instance, the committed key if this version knows its hash,
    /// and `R`'s signature if it can verify `R`'s scheme. Keys and hashes only
    /// a later version knows are checked by that version alone.
    pub fn upgrade(version: u32, auth: Auth) -> Promise {
        require!(version > VERSION, "can only upgrade to a newer version");
        let action = match &auth {
            Auth::Register(_) => format!("register on v{version}"),
            Auth::Rotate(_) => format!("upgrade to v{version}"),
        };
        match &auth {
            Auth::Register(r) => {
                let key = bound_key(&r.key);
                require!(read_entry().is_none(), "already registered");
                if key.verifiable() {
                    key.verify(
                        &r.signature,
                        &message(&action, &r.commitment),
                        r.nonce.as_ref(),
                        r.format.unwrap_or_default(),
                    );
                }
            }
            Auth::Rotate(r) => {
                let (commitment, _, _, revealed_at) =
                    read_entry().unwrap_or_else(|| env::panic_str("not registered"));
                require!(revealed_at.is_none(), "already recovered");
                if HASHES.iter().any(|h| h.0 == commitment.hash) {
                    let (key, _) = reveal(&r.revealed);
                    if key.verifiable() {
                        key.verify(
                            &r.signature,
                            &message(&action, &r.commitment),
                            r.nonce.as_ref(),
                            r.format.unwrap_or_default(),
                        );
                    }
                }
            }
        }
        let code: AccountId = format!("v{version}.{REGISTRY}").parse().unwrap();
        Promise::new(env::current_account_id())
            .use_global_contract_by_account_id(code)
            .function_call_weight(
                "migrate".to_owned(),
                json!({ "auth": auth }).to_string().into_bytes(),
                NearToken::from_yoctonear(0),
                Gas::from_gas(0),
                GasWeight(1),
            )
    }

    /// Called by [`Self::upgrade`] right after switching to this version, which
    /// verifies the authorization: an empty instance registers here (signed by
    /// `K`), a registered one rotates its commitment (signed by `R`).
    pub fn migrate(auth: Auth) {
        require!(
            env::predecessor_account_id() == env::current_account_id(),
            "only via upgrade"
        );
        match auth {
            Auth::Register(registration) => register_key(registration),
            Auth::Rotate(rotation) => rotate(rotation, &format!("upgrade to v{VERSION}")),
        }
    }

    pub fn get() -> Option<Entry> {
        read_entry().map(
            |(commitment, registered_at, updated_at, revealed_at)| Entry {
                commitment: commitment.to_string(),
                registered_at,
                updated_at,
                revealed_at,
            },
        )
    }

    pub fn version() -> u32 {
        VERSION
    }
}

/// Verifies `registration` by the key this account is bound to and stores the
/// first entry. The message names this version, so a registration signed for
/// one version cannot be used to move the instance to another.
fn register_key(registration: Registration) {
    let key = bound_key(&registration.key);
    require!(env::storage_read(ENTRY).is_none(), "already registered");
    let new = Commitment::parse(
        &registration.commitment,
        registration.custom.unwrap_or(false),
    );
    key.verify(
        &registration.signature,
        &message(&format!("register on v{VERSION}"), &registration.commitment),
        registration.nonce.as_ref(),
        registration.format.unwrap_or_default(),
    );
    let now = env::block_height();
    write_entry(&new, now, now, None);
}

/// Parses `key` and checks that this account is the one bound to it.
fn bound_key(key: &str) -> Key {
    let key = Key::parse(key);
    require!(
        env::current_account_id() == canonical_account(&key.digest(KEY_HASH)),
        "not the canonical account for this key"
    );
    key
}

/// Verifies `rotation` by the currently committed key for `action` and stores
/// its new commitment, keeping the original registration height.
fn rotate(rotation: Rotation, action: &str) {
    let (key, (_, registered_at, _, _)) = reveal(&rotation.revealed);
    let new = Commitment::parse(&rotation.commitment, rotation.custom.unwrap_or(false));
    key.verify(
        &rotation.signature,
        &message(action, &rotation.commitment),
        rotation.nonce.as_ref(),
        rotation.format.unwrap_or_default(),
    );
    write_entry(&new, registered_at, env::block_height(), None);
}

/// Parses `revealed`, checks it against the stored commitment of a
/// not-yet-recovered instance and returns it with the stored entry.
fn reveal(revealed: &str) -> (Key, StoredEntry) {
    let entry = read_entry().unwrap_or_else(|| env::panic_str("not registered"));
    let (commitment, _, _, revealed_at) = &entry;
    require!(revealed_at.is_none(), "already recovered");
    let key = Key::parse(revealed);
    require!(
        key.scheme == commitment.scheme,
        "revealed key scheme does not match commitment"
    );
    if let Some(&(_, lens, _)) = SCHEMES.iter().find(|s| s.0 == key.scheme) {
        require!(lens.contains(&key.raw.len()), "invalid key length");
    }
    require!(
        key.digest(&commitment.hash) == commitment.digest,
        "revealed key does not match commitment"
    );
    (key, entry)
}

/// `NEAR recovery: <action> <this account> commitment <scheme>:<hash>:<hex>`
fn message(action: &str, commitment: &str) -> String {
    format!(
        "NEAR recovery: {action} {} commitment {commitment}",
        env::current_account_id()
    )
}

struct Key {
    scheme: String,
    raw: Vec<u8>,
}

impl Key {
    /// Parses `"<scheme>:<base64>"` of any well-formed scheme name.
    fn parse(s: &str) -> Self {
        let (scheme, raw) = split(s);
        require!(raw.len() <= MAX_KEY_LEN, "key too long");
        Self { scheme, raw }
    }

    /// `hash("<scheme>:" ‖ raw)`
    fn digest(&self, hash: &str) -> Vec<u8> {
        digest(hash, &[self.scheme.as_bytes(), b":", &self.raw].concat())
    }

    /// Whether this version verifies signatures of this key's scheme.
    fn verifiable(&self) -> bool {
        SCHEMES.iter().any(|s| s.0 == self.scheme && s.2.is_some())
    }

    fn canonical(&self) -> String {
        format!("{}:{}", self.scheme, BASE64.encode(&self.raw))
    }

    /// Verifies `signature` (`"<scheme>:<base64>"`) over `message` wrapped in `format`.
    fn verify(&self, signature: &str, message: &str, nonce: Option<&Base64VecU8>, format: Format) {
        let (lens, sig_len) = SCHEMES
            .iter()
            .find_map(|s| (s.0 == self.scheme).then_some((s.1, s.2?)))
            .unwrap_or_else(|| env::panic_str("scheme cannot be verified on-chain"));
        require!(lens.contains(&self.raw.len()), "invalid key length");
        let (scheme, sig) = split(signature);
        require!(scheme == self.scheme, "signature scheme does not match key");
        require!(sig.len() == sig_len, "invalid signature length");
        let secp = scheme == "secp256k1";
        require!(
            match format {
                Format::Nep413 => true,
                Format::Eip191 | Format::Bitcoin => secp,
                Format::Raw => !secp,
            },
            "format does not support this scheme"
        );

        let msg = message.as_bytes();
        let signed: Vec<u8> = match format {
            Format::Nep413 => {
                let nonce: [u8; 32] = nonce
                    .and_then(|n| n.0[..].try_into().ok())
                    .unwrap_or_else(|| env::panic_str("nep413 requires a 32-byte nonce"));
                let payload =
                    borsh::to_vec(&(NEP413_TAG, message, nonce, REGISTRY, None::<String>)).unwrap();
                env::sha256_array(payload).to_vec()
            }
            Format::Eip191 => env::keccak256_array(
                [
                    b"\x19Ethereum Signed Message:\n",
                    msg.len().to_string().as_bytes(),
                    msg,
                ]
                .concat(),
            )
            .to_vec(),
            Format::Bitcoin => {
                // varint(len): messages here are far below 0xfd bytes.
                require!(msg.len() < 0xfd, "message too long");
                let data = [
                    b"\x18Bitcoin Signed Message:\n",
                    &[msg.len() as u8][..],
                    msg,
                ]
                .concat();
                env::sha256_array(env::sha256_array(data)).to_vec()
            }
            Format::Raw => msg.to_vec(),
        };

        let pk = &self.raw[..];
        let ok = match scheme.as_str() {
            "ed25519" => {
                env::ed25519_verify(sig[..].try_into().unwrap(), &signed, pk.try_into().unwrap())
            }
            "secp256k1" => {
                // NEAR and Ethereum: r ‖ s ‖ v, v in {0, 1} or {27, 28}.
                // Bitcoin: header ‖ r ‖ s, header 27..=42 encodes v and the address type.
                let (rs, v) = match (format, sig[0], sig[64]) {
                    (Format::Bitcoin, h @ 27..=42, _) => (&sig[1..], (h - 27) & 3),
                    (Format::Nep413 | Format::Eip191, _, v @ (0 | 1 | 27 | 28)) => {
                        (&sig[..64], v % 27)
                    }
                    _ => env::panic_str("invalid recovery id"),
                };
                env::ecrecover(&signed, rs, v, true).is_some_and(|r| r[..] == *pk)
            }
            _ => ml_dsa_verify(&sig, &signed, pk),
        };
        require!(ok, "invalid signature");
    }
}

/// Splits `"<scheme>:<base64>"` into the scheme name and decoded bytes.
fn split(s: &str) -> (String, Vec<u8>) {
    let (scheme, data) = s
        .split_once(':')
        .unwrap_or_else(|| env::panic_str("expected <scheme>:<base64>"));
    check_name(scheme, "invalid scheme name");
    let raw = BASE64
        .decode(data)
        .unwrap_or_else(|_| env::panic_str("invalid base64"));
    (scheme.to_owned(), raw)
}

/// Any scheme or hash name must be `[a-z0-9-]{1,32}`: a separator-free token
/// that is safe to embed in messages and event JSON.
fn check_name(name: &str, error: &str) {
    require!(
        (1..=MAX_NAME_LEN).contains(&name.len())
            && name
                .bytes()
                .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-')),
        error
    );
}

/// Account derived from the v0 init for a key with hash `k`: every key has
/// exactly one instance, whatever version it runs now.
fn canonical_account(k: &[u8]) -> AccountId {
    // borsh(UniversalStateInit::V1 { code: Some(GlobalContractIdentifier::AccountId(v0.recover)),
    //                                data: {"k": k}, access_keys: {} })
    let init = borsh::to_vec(&(
        0u8,
        Some((1u8, format!("v0.{REGISTRY}"))),
        vec![(b"k".to_vec(), k.to_vec())],
        0u32,
    ))
    .unwrap();
    universal_account_id(&init)
}

/// `<scheme>:<hash>:<hex digest>`
struct Commitment {
    scheme: String,
    hash: String,
    digest: Vec<u8>,
}

impl Commitment {
    /// Parses a new commitment. The scheme and the hash must be known to this
    /// version unless `custom`. Lowercase hex only, so the string signed in the
    /// message is canonical.
    fn parse(s: &str, custom: bool) -> Self {
        let mut parts = s.splitn(3, ':');
        let (Some(scheme), Some(hash), Some(hex)) = (parts.next(), parts.next(), parts.next())
        else {
            env::panic_str("expected <scheme>:<hash>:<hex>")
        };
        check_name(scheme, "invalid scheme name");
        check_name(hash, "invalid hash name");
        require!(
            custom || SCHEMES.iter().any(|s| s.0 == scheme),
            "unknown scheme; set custom to commit to a non-canonical one"
        );
        match HASHES.iter().find(|h| h.0 == hash) {
            Some(&(_, len)) => require!(hex.len() == 2 * len, "invalid commitment length"),
            None => require!(
                custom,
                "unknown hash; set custom to commit to a hash this version cannot reveal"
            ),
        }
        require!(
            hex.len() % 2 == 0 && CUSTOM_DIGEST_LEN.contains(&(hex.len() / 2)),
            "invalid commitment length"
        );
        let nibble = |c: u8| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => env::panic_str("commitment must be lowercase hex"),
        };
        let digest = hex
            .as_bytes()
            .chunks(2)
            .map(|p| nibble(p[0]) << 4 | nibble(p[1]))
            .collect();
        Self {
            scheme: scheme.to_owned(),
            hash: hash.to_owned(),
            digest,
        }
    }
}

impl std::fmt::Display for Commitment {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}:{}:", self.scheme, self.hash)?;
        self.digest.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// `(commitment, registered_at, updated_at, revealed_at)`
type StoredEntry = (Commitment, u64, u64, Option<u64>);

fn read_entry() -> Option<StoredEntry> {
    let (scheme, hash, digest, registered_at, updated_at, revealed_at): (
        String,
        String,
        Vec<u8>,
        u64,
        u64,
        Option<u64>,
    ) = borsh::from_slice(&env::storage_read(ENTRY)?).unwrap();
    let commitment = Commitment {
        scheme,
        hash,
        digest,
    };
    Some((commitment, registered_at, updated_at, revealed_at))
}

fn write_entry(c: &Commitment, registered_at: u64, updated_at: u64, revealed_at: Option<u64>) {
    let entry = (
        &c.scheme,
        &c.hash,
        &c.digest,
        registered_at,
        updated_at,
        revealed_at,
    );
    env::storage_write(ENTRY, &borsh::to_vec(&entry).unwrap());
}

const fn parse_u32(s: &str) -> u32 {
    let (b, mut i, mut n) = (s.as_bytes(), 0, 0u32);
    while i < b.len() {
        assert!(b[i].is_ascii_digit(), "RECOVER_VERSION must be a number");
        n = n * 10 + (b[i] - b'0') as u32;
        i += 1;
    }
    n
}

// Protocol v87 host functions that near-sdk does not wrap yet.
#[cfg(target_family = "wasm")]
mod host {
    unsafe extern "C" {
        pub fn ml_dsa_verify(
            sig_len: u64,
            sig_ptr: u64,
            msg_len: u64,
            msg_ptr: u64,
            pk_len: u64,
            pk_ptr: u64,
        ) -> u64;
        pub fn universal_state_init_to_account_id(len: u64, ptr: u64, register_id: u64);
        pub fn sha3_512(len: u64, ptr: u64, register_id: u64);
        #[cfg(feature = "test-hash")]
        pub fn sha3_384(len: u64, ptr: u64, register_id: u64);
    }
}

/// Computes `hash(data)` for a hash from [`HASHES`].
#[cfg(target_family = "wasm")]
fn digest(hash: &str, data: &[u8]) -> Vec<u8> {
    let host_fn = match hash {
        "sha3-512" => host::sha3_512,
        #[cfg(feature = "test-hash")]
        "sha3-384" => host::sha3_384,
        _ => env::panic_str("unsupported hash"),
    };
    unsafe { host_fn(data.len() as _, data.as_ptr() as _, 0) };
    env::read_register(0).unwrap()
}

#[cfg(not(target_family = "wasm"))]
fn digest(_: &str, _: &[u8]) -> Vec<u8> {
    unimplemented!("only available on-chain")
}

#[cfg(target_family = "wasm")]
fn ml_dsa_verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    unsafe {
        host::ml_dsa_verify(
            sig.len() as _,
            sig.as_ptr() as _,
            msg.len() as _,
            msg.as_ptr() as _,
            pk.len() as _,
            pk.as_ptr() as _,
        ) == 1
    }
}

#[cfg(target_family = "wasm")]
fn universal_account_id(init: &[u8]) -> AccountId {
    unsafe { host::universal_state_init_to_account_id(init.len() as _, init.as_ptr() as _, 0) };
    let id = env::read_register(0).unwrap();
    String::from_utf8(id).unwrap().parse().unwrap()
}

#[cfg(not(target_family = "wasm"))]
fn ml_dsa_verify(_: &[u8], _: &[u8], _: &[u8]) -> bool {
    unimplemented!("only available on-chain")
}

#[cfg(not(target_family = "wasm"))]
fn universal_account_id(_: &[u8]) -> AccountId {
    unimplemented!("only available on-chain")
}
