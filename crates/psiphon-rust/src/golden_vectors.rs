/*
 * Copyright (c) 2026 Psiphon-Rust contributors
 *
 * Golden protocol vectors derived from Psiphon Inc.'s `psiphon-tunnel-core`
 * at commit 515c9365b86dda204e0759e870f2ba6690e043f4 (GNU GPL v3 or later).
 * The constants below are copied from
 * `psiphond-loopback/gen-vectors/vectors.json` and `GOLDEN_VECTORS.md`.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

//! Hard-coded golden vectors from the Go reference implementation
//! (`psiphond-loopback/gen-vectors/vectors.json`, commit `515c9365`).
//! These tests must never be adjusted to fit the implementation; any
//! mismatch means the Rust implementation diverges from upstream.

use crate::ossh::{
    derive_key, derive_key_digests, derive_salted_seed, init_obfuscator_ciphers,
    make_client_preamble_with_seed_and_prefix_seed, make_terminator, parse_client_preamble,
    ClientConfig, ClientPrefixConfig, ObfuscatedSshStream, PsiphonPrng, Rc4, ServerConfig,
    OBFUSCATE_CLIENT_TO_SERVER_IV, OBFUSCATE_SERVER_TO_CLIENT_IV, SSH_PADDING_PRNG_SALT,
    SSH_PREFIX_SPLIT_PRNG_SALT,
};

fn bytes(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str).expect("valid hex vector")
}

fn arr16(hex_str: &str) -> [u8; 16] {
    bytes(hex_str).try_into().expect("16 bytes")
}

fn arr32(hex_str: &str) -> [u8; 32] {
    bytes(hex_str).try_into().expect("32 bytes")
}

// ---------------------------------------------------------------------------
// Vector Set 1: deriveKey / RC4 (Case 1A + 1B)
// ---------------------------------------------------------------------------

#[test]
fn golden_derive_key_and_rc4_case_1a_hex64_keyword() {
    let seed = arr16("000102030405060708090a0b0c0d0e0f");
    let keyword = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    let c2s_key = derive_key(&seed, keyword.as_bytes(), OBFUSCATE_CLIENT_TO_SERVER_IV);
    let s2c_key = derive_key(&seed, keyword.as_bytes(), OBFUSCATE_SERVER_TO_CLIENT_IV);
    assert_eq!(
        hex::encode(c2s_key),
        "dcef84d7a19fbd39c63b3671cec720cd"
    );
    assert_eq!(
        hex::encode(s2c_key),
        "fd7c3f757fb23bd3dd5c096e0935bf35"
    );
    let (c2s_d0, c2s_d6000) =
        derive_key_digests(&seed, keyword.as_bytes(), OBFUSCATE_CLIENT_TO_SERVER_IV);
    assert_eq!(hex::encode(c2s_d0), "78b58c818f19d9584a01a31bbc0ded15109b5fe7");
    assert_eq!(
        hex::encode(c2s_d6000),
        "dcef84d7a19fbd39c63b3671cec720cdead12e1e"
    );
    let (s2c_d0, s2c_d6000) =
        derive_key_digests(&seed, keyword.as_bytes(), OBFUSCATE_SERVER_TO_CLIENT_IV);
    assert_eq!(hex::encode(s2c_d0), "2ae797b700e916b8f8e2f54ec9d2155bb6f14865");
    assert_eq!(
        hex::encode(s2c_d6000),
        "fd7c3f757fb23bd3dd5c096e0935bf357d8cc4a6"
    );

    let (mut c2s_cipher, mut s2c_cipher) = init_obfuscator_ciphers(&seed, keyword).unwrap();
    let mut c2s_keystream = vec![0u8; 64];
    c2s_cipher.apply_keystream(&mut c2s_keystream);
    assert_eq!(
        hex::encode(&c2s_keystream),
        concat!(
            "59d2397d794d0f39b2481b5a0bb291ff743e92a047cb72c5ce6a142d84982884",
            "2b9cce84e0f02641058287d07851b9fa73134a3682410daa6d623304c520c932"
        )
    );
    let mut s2c_keystream = vec![0u8; 64];
    s2c_cipher.apply_keystream(&mut s2c_keystream);
    assert_eq!(
        hex::encode(&s2c_keystream),
        concat!(
            "24617620698a132d15bc15fa2673cf08dc30167421cbbfe12cc3b372843c1d7b",
            "77d8567f4a64819c9271489139dcb4bb142673ddb6d086f27b7fb1aa3cdb15e2"
        )
    );

    // Sample encryption from offset 0 with a fresh C2S RC4 stream.
    let mut sample_cipher = Rc4::new(&c2s_key);
    let mut sample = b"SSH-2.0-PsiphonRustSpike\r\n".to_vec();
    sample_cipher.apply_keystream(&mut sample);
    assert_eq!(
        hex::encode(sample),
        "0a8171504b633f14e23b722a63ddffad014de6f337a219a0c360"
    );
}

#[test]
fn golden_derive_key_and_rc4_case_1b_short_ascii_keyword() {
    let seed = arr16("a5a5a5a5a5a5a5a55a5a5a5a5a5a5a5a");
    let keyword = "test-obfuscation-keyword";

    let c2s_key = derive_key(&seed, keyword.as_bytes(), OBFUSCATE_CLIENT_TO_SERVER_IV);
    let s2c_key = derive_key(&seed, keyword.as_bytes(), OBFUSCATE_SERVER_TO_CLIENT_IV);
    assert_eq!(
        hex::encode(c2s_key),
        "fc950f7dfb9c0b781c51d0da3669ad9c"
    );
    assert_eq!(
        hex::encode(s2c_key),
        "6a4cd02344354e8502aae3c809e53cc0"
    );
    let (c2s_d0, c2s_d6000) =
        derive_key_digests(&seed, keyword.as_bytes(), OBFUSCATE_CLIENT_TO_SERVER_IV);
    assert_eq!(hex::encode(c2s_d0), "da3783d12ab9acd9dbf5ad12d1ca41090981641d");
    assert_eq!(
        hex::encode(c2s_d6000),
        "fc950f7dfb9c0b781c51d0da3669ad9ce1a2aaf0"
    );
    let (s2c_d0, s2c_d6000) =
        derive_key_digests(&seed, keyword.as_bytes(), OBFUSCATE_SERVER_TO_CLIENT_IV);
    assert_eq!(hex::encode(s2c_d0), "7184c03fdaf9e8439c9072b375d9b3709b67d1c3");
    assert_eq!(
        hex::encode(s2c_d6000),
        "6a4cd02344354e8502aae3c809e53cc0f7ac69dc"
    );

    let (mut c2s_cipher, mut s2c_cipher) = init_obfuscator_ciphers(&seed, keyword).unwrap();
    let mut c2s_ks = vec![0u8; 32];
    c2s_cipher.apply_keystream(&mut c2s_ks);
    assert_eq!(
        hex::encode(c2s_ks),
        "fbab483de1c23674147c0745c280a8c45724b93a243e483f29d4563b9b4ae013"
    );
    let mut s2c_ks = vec![0u8; 32];
    s2c_cipher.apply_keystream(&mut s2c_ks);
    assert_eq!(
        hex::encode(s2c_ks),
        "82186bfdf5c8ac93c55acde8ef4c3c8dd8c807e07cd60b28eaa1bdd8e68b83a4"
    );
}

// ---------------------------------------------------------------------------
// Vector Set 2: ChaCha20 PRNG, sequential calls, Padding, salted seeds
// ---------------------------------------------------------------------------

#[test]
fn golden_chacha20_prng_and_salted_seeds() {
    let seed = arr32("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f");

    // Raw ChaCha20 stream: block 0 (64B), then block 1 first 16B.
    let mut raw = PsiphonPrng::from_seed(seed);
    let mut block0 = [0u8; 64];
    raw.fill_bytes(&mut block0);
    assert_eq!(
        hex::encode(block0),
        concat!(
            "a7b643996b67ce0c4cc56d0b46085b47b7f5efc9e64d1083a1687bfc656e0808",
            "8460e51dda833847c48ad3c6a3cf75145b6abcc8107efbc250c3083b709f2f34"
        )
    );
    let mut block1_first16 = [0u8; 16];
    raw.fill_bytes(&mut block1_first16);
    assert_eq!(
        hex::encode(block1_first16),
        "081a1412ee72e1841c6a4a1b0bcd601e"
    );

    // Sequential Go math/rand-compatible call sequence from a fresh PRNG.
    let mut seq = PsiphonPrng::from_seed(seed);
    assert_eq!(seq.uint64(), 0xa7b643996b67ce0c);
    assert_eq!(seq.uint64(), 0x4cc56d0b46085b47);
    assert_eq!(seq.int63(), 0x37f5efc9e64d1083);
    assert_eq!(seq.intn(100), 12);
    assert_eq!(seq.intn(8161), 1812);
    assert_eq!(seq.range(32, 8192), 6875);
    assert_eq!(seq.range(32, 64), 38);

    // Padding(32, 64) from a fresh PRNG.
    let mut pad_prng = PsiphonPrng::from_seed(seed);
    let pad = pad_prng.padding(32, 64);
    assert_eq!(pad.len(), 41);
    assert_eq!(
        hex::encode(&pad),
        concat!(
            "4cc56d0b46085b47b7f5efc9e64d1083a1687bfc656e08088460e51dda833847",
            "c48ad3c6a3cf75145b"
        )
    );

    // Padding(32, 8192) from a fresh PRNG.
    let mut pad8192_prng = PsiphonPrng::from_seed(seed);
    let pad8192 = pad8192_prng.padding(32, 8192);
    assert_eq!(pad8192.len(), 434);
    assert_eq!(
        hex::encode(&pad8192[..32]),
        "4cc56d0b46085b47b7f5efc9e64d1083a1687bfc656e08088460e51dda833847"
    );
    assert_eq!(
        hex::encode(&pad8192[pad8192.len() - 16..]),
        "729669e7598577e8282d993add38d4ba"
    );
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(&pad8192);
    assert_eq!(
        hex::encode(digest),
        "b6a05b665333145acea2c161c03df53615d1eb79da6ccf0cc1a3aa596f9923b2"
    );

    // HKDF-SHA256 salted seeds.
    assert_eq!(
        hex::encode(derive_salted_seed(&seed, SSH_PADDING_PRNG_SALT)),
        "1e4eedda50b73359728816803332dc0dac199a2d86bc23d62e605eee4aaf92c6"
    );
    assert_eq!(
        hex::encode(derive_salted_seed(&seed, SSH_PREFIX_SPLIT_PRNG_SALT)),
        "7480b00517bdb9aedc689e5c1d788073b425b7a372a993f96b39b548cc5985f7"
    );
}

// ---------------------------------------------------------------------------
// Vector Set 3: Client preamble, no prefix (Case 3A, full wire bytes)
// ---------------------------------------------------------------------------

#[test]
fn golden_client_preamble_case_3a_full_wire_bytes() {
    let keyword = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let obfuscator_seed = arr16("000102030405060708090a0b0c0d0e0f");
    let padding_seed = arr32("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f");

    let mut padding_prng = PsiphonPrng::from_seed(padding_seed);
    let (mut c2s_cipher, _s2c) = init_obfuscator_ciphers(&obfuscator_seed, keyword).unwrap();
    let preamble = make_client_preamble_with_seed_and_prefix_seed(
        keyword,
        None,
        &mut padding_prng,
        32,
        64,
        &obfuscator_seed,
        &mut c2s_cipher,
        None,
    )
    .unwrap();

    assert_eq!(preamble.padding_len, 41);
    assert_eq!(preamble.prefix_len, 0);
    assert_eq!(preamble.wire_bytes.len(), 65);
    assert_eq!(
        hex::encode(&preamble.wire_bytes),
        concat!(
            "000102030405060708090a0b0c0d0e0f5227f303794d0f10fe8d76514dbacab8",
            "c3cb7d69a18662466f026fd1e1f6208caffc2b993a731e06c1085416db9eccee",
            "28"
        )
    );

    // Preamble after C2S RC4 stream continues at offset 49.
    let mut post = vec![0u8; 32];
    c2s_cipher.apply_keystream(&mut post);
    assert_eq!(
        hex::encode(&post),
        "134a3682410daa6d623304c520c932dc7a26abfa69a307ddf1aaddb48725884a"
    );

    // Server parses the wire bytes and derives the same padding seed.
    let parsed = parse_client_preamble(&preamble.wire_bytes, keyword).unwrap();
    assert_eq!(parsed.consumed, 65);
    let extracted = parsed.extracted_padding_seed.unwrap();
    assert_eq!(
        hex::encode(extracted),
        "4cc56d0b46085b47b7f5efc9e64d1083a1687bfc656e08088460e51dda833847"
    );
    assert_eq!(
        hex::encode(derive_salted_seed(&extracted, SSH_PADDING_PRNG_SALT)),
        "c3ac58efa38559b4d997f25f9f124e330c30b85c2f379cee2cce25e0492e5e05"
    );
}

#[test]
fn golden_client_preamble_case_3b_default_padding_full_vector() {
    use sha2::Digest as _;

    let keyword = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let obfuscator_seed = arr16("000102030405060708090a0b0c0d0e0f");
    let padding_seed = arr32("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f");

    let mut padding_prng = PsiphonPrng::from_seed(padding_seed);
    let (mut c2s_cipher, _s2c) = init_obfuscator_ciphers(&obfuscator_seed, keyword).unwrap();
    let preamble = make_client_preamble_with_seed_and_prefix_seed(
        keyword,
        None,
        &mut padding_prng,
        32,
        8192,
        &obfuscator_seed,
        &mut c2s_cipher,
        None,
    )
    .unwrap();

    assert_eq!(preamble.padding_len, 434);
    assert_eq!(preamble.prefix_len, 0);
    assert_eq!(preamble.wire_bytes.len(), 458);
    assert_eq!(
        hex::encode(&preamble.wire_bytes[..64]),
        "000102030405060708090a0b0c0d0e0f5227f303794d0e8bfe8d76514dbacab8c3cb7d69a18662466f026fd1e1f6208caffc2b993a731e06c1085416db9eccee"
    );
    assert_eq!(
        hex::encode(&preamble.wire_bytes[preamble.wire_bytes.len() - 32..]),
        "8e074c2a4d71659e1c855ff8d8f6ab9d0d5662712b444db6ee39d316c67d37d2"
    );
    // Full-preamble digest from vectors.json: binds every byte of the 458B wire.
    assert_eq!(
        hex::encode(sha2::Sha256::digest(&preamble.wire_bytes)),
        "88285ecfea65943a4a5bc5c336c9fb7ddf79a5bb2e14652fcb8e0c285498c6f7"
    );

    let mut post = vec![0u8; 32];
    c2s_cipher.apply_keystream(&mut post);
    assert_eq!(
        hex::encode(&post),
        "bbfcd2e333f62c4ed1a674c7c86f86b3c2440c9819bf4be3dfe861b304231aef"
    );

    let parsed = parse_client_preamble(&preamble.wire_bytes, keyword).unwrap();
    assert_eq!(parsed.consumed, 458);
    assert_eq!(
        hex::encode(parsed.extracted_padding_seed.unwrap()),
        "4cc56d0b46085b47b7f5efc9e64d1083a1687bfc656e08088460e51dda833847"
    );
    assert_eq!(
        hex::encode(derive_salted_seed(
            &parsed.extracted_padding_seed.unwrap(),
            SSH_PADDING_PRNG_SALT
        )),
        "c3ac58efa38559b4d997f25f9f124e330c30b85c2f379cee2cce25e0492e5e05"
    );
}

// ---------------------------------------------------------------------------
// Vector Set 4: Prefixed preamble (Case 4A and short-prefix Case 4B)
// ---------------------------------------------------------------------------

#[test]
fn golden_prefixed_preamble_case_4a_24byte_prefix() {
    let keyword = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let obfuscator_seed = arr16("000102030405060708090a0b0c0d0e0f");
    let padding_seed = arr32("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f");
    let prefix = bytes("474554202f20485454502f312e310d0a486f73743a20780d");
    assert_eq!(prefix.len(), 24);

    assert_eq!(
        hex::encode(make_terminator(keyword, &prefix, OBFUSCATE_CLIENT_TO_SERVER_IV).unwrap()),
        "59156564f31efbc8cd48f13110235ef7"
    );

    let prefix_cfg = ClientPrefixConfig {
        spec_name: "test-prefix-24".to_owned(),
        prefix_bytes: prefix,
    };
    let mut padding_prng = PsiphonPrng::from_seed(padding_seed);
    let (mut c2s_cipher, _s2c) = init_obfuscator_ciphers(&obfuscator_seed, keyword).unwrap();
    let preamble = make_client_preamble_with_seed_and_prefix_seed(
        keyword,
        Some(&prefix_cfg),
        &mut padding_prng,
        32,
        64,
        &obfuscator_seed,
        &mut c2s_cipher,
        None,
    )
    .unwrap();

    assert_eq!(preamble.prefix_len, 24);
    assert_eq!(preamble.wire_bytes.len(), 123);
    assert_eq!(
        hex::encode(&preamble.wire_bytes),
        concat!(
            "474554202f20485454502f312e310d0a486f73743a20780d59156564f31efbc8",
            "cd48f13110235ef7000102030405060708090a0b0c0d0e0f5227f303794d0f10",
            "fe8d76514dbacab8c3cb7d69a18662466f026fd1e1f6208caffc2b993a731e06",
            "c1085416db9eccee28134b368c3568d9194f4376a046a04af14812"
        )
    );

    let mut post = vec![0u8; 32];
    c2s_cipher.apply_keystream(&mut post);
    assert_eq!(
        hex::encode(&post),
        "abfa69a307ddf1aaddb48725884a4ed62c670b07ee6b3023b36fb74ead63fe9a"
    );

    let parsed = parse_client_preamble(&preamble.wire_bytes, keyword).unwrap();
    assert_eq!(parsed.prefix_spec_name.as_deref(), Some("test-prefix-24"));
    assert_eq!(parsed.consumed, 123);
}

#[test]
fn golden_prefixed_preamble_case_4b_short_prefix_padded_to_24() {
    let keyword = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let obfuscator_seed = arr16("000102030405060708090a0b0c0d0e0f");
    let padding_seed = arr32("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f");
    let prefix_seed = arr32("303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f");

    let prefix_cfg = ClientPrefixConfig {
        spec_name: "short-pfx".to_owned(),
        prefix_bytes: b"HELLO123".to_vec(),
    };
    let mut padding_prng = PsiphonPrng::from_seed(padding_seed);
    let (mut c2s_cipher, _s2c) = init_obfuscator_ciphers(&obfuscator_seed, keyword).unwrap();
    let preamble = make_client_preamble_with_seed_and_prefix_seed(
        keyword,
        Some(&prefix_cfg),
        &mut padding_prng,
        32,
        64,
        &obfuscator_seed,
        &mut c2s_cipher,
        Some(&prefix_seed),
    )
    .unwrap();

    let padded_prefix = bytes("48454c4c4f31323374f543e11cfd997639a161c3145aaa4d");
    assert_eq!(padded_prefix.len(), 24);
    assert_eq!(preamble.prefix_len, 24);
    assert_eq!(&preamble.wire_bytes[..24], padded_prefix.as_slice());
    assert_eq!(
        hex::encode(make_terminator(keyword, &padded_prefix, OBFUSCATE_CLIENT_TO_SERVER_IV).unwrap()),
        "7c0b2c83124726a7be160a52f534d7d6"
    );
    assert_eq!(preamble.wire_bytes.len(), 118);
    assert_eq!(
        hex::encode(&preamble.wire_bytes),
        concat!(
            "48454c4c4f31323374f543e11cfd997639a161c3145aaa4d7c0b2c83124726a7",
            "be160a52f534d7d6000102030405060708090a0b0c0d0e0f5227f303794d0f10",
            "fe8d76514dbacab8c3cb7d69a18662466f026fd1e1f6208caffc2b993a731e06",
            "c1085416db9eccee28134b368b3265c51f161e74a358"
        )
    );

    let mut post = vec![0u8; 32];
    c2s_cipher.apply_keystream(&mut post);
    assert_eq!(
        hex::encode(&post),
        "c932dc7a26abfa69a307ddf1aaddb48725884a4ed62c670b07ee6b3023b36fb7"
    );

    let parsed = parse_client_preamble(&preamble.wire_bytes, keyword).unwrap();
    assert_eq!(parsed.prefix_spec_name.as_deref(), Some("short-pfx"));
    assert_eq!(parsed.consumed, 118);
}

#[tokio::test]
async fn golden_set5_obfuscated_ssh_conn_newkeys_full_wire() {
    use sha2::Digest as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let keyword = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let obfuscator_seed = arr16("000102030405060708090a0b0c0d0e0f");
    let padding_seed = arr32("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f");

    // ---- Client (C2S) wire stream via the public stream API ----
    let client_ident = b"SSH-2.0-PsiphonRustSpike\r\n";
    let client_kex_plain = bytes("000000160414aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000");
    let client_newkeys_plain = bytes("000000080615000000000000");
    let client_post_clear = b"POST-NEWKEYS-C2S-CLEAR";

    let mut client_cfg = ClientConfig::new(keyword);
    client_cfg.obfuscator_seed = Some(obfuscator_seed);
    client_cfg.padding_prng_seed = Some(padding_seed);
    client_cfg.min_padding = Some(32);
    client_cfg.max_padding = Some(64);
    // The Go reference capture encrypts raw KEX packets without extra write padding.
    client_cfg.enable_kex_extra_padding = false;

    let (client_io, mut capture_io) = tokio::io::duplex(128 * 1024);
    let mut client = ObfuscatedSshStream::new_client(client_io, client_cfg).unwrap();
    let mut plain_stream = Vec::new();
    plain_stream.extend_from_slice(client_ident);
    plain_stream.extend_from_slice(&client_kex_plain);
    plain_stream.extend_from_slice(&client_newkeys_plain);
    plain_stream.extend_from_slice(client_post_clear);
    client.write_all(&plain_stream).await.unwrap();
    client.flush().await.unwrap();
    drop(client);
    let mut c2s_wire = Vec::new();
    capture_io.read_to_end(&mut c2s_wire).await.unwrap();

    let preamble_len = 65;
    let expected_ident = bytes("40197eaf73239a4032406db548a65c8e0f55dfa919ca6cb8fca0");
    let expected_kex_wire = bytes("ddb487338c5ee47c86cda1ad44c19a8919c51de407c9fe9a030a");
    let expected_newkeys_wire = bytes("3fb7124a96abb2a01d721e8e");
    assert_eq!(
        c2s_wire.len(),
        preamble_len
            + expected_ident.len()
            + expected_kex_wire.len()
            + expected_newkeys_wire.len()
            + client_post_clear.len()
    );
    let mut off = preamble_len;
    assert_eq!(&c2s_wire[off..off + expected_ident.len()], expected_ident.as_slice());
    off += expected_ident.len();
    assert_eq!(&c2s_wire[off..off + expected_kex_wire.len()], expected_kex_wire.as_slice());
    off += expected_kex_wire.len();
    assert_eq!(
        &c2s_wire[off..off + expected_newkeys_wire.len()],
        expected_newkeys_wire.as_slice()
    );
    off += expected_newkeys_wire.len();
    assert_eq!(&c2s_wire[off..], client_post_clear.as_slice());

    // ---- Server (S2C) wire stream driven by accept_server over a duplex ----
    let server_ident = b"SSH-2.0-Psiphon\r\n";
    let server_kex_payload = bytes("14bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    assert_eq!(server_kex_payload.len(), 17);
    let server_kex_plain = bytes("000000160414bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb00000000");
    let server_newkeys_plain = bytes("000000080615000000000000");
    let server_post_clear = b"POST-NEWKEYS-S2C-CLEAR";

    let (server_io, mut raw_client_io) = tokio::io::duplex(256 * 1024);
    raw_client_io.write_all(&c2s_wire).await.unwrap();
    let mut server_cfg = ServerConfig::new(keyword);
    server_cfg.enable_kex_extra_padding = true;
    let mut server = ObfuscatedSshStream::accept_server(server_io, server_cfg)
        .await
        .unwrap();
    let mut server_plain = Vec::new();
    server_plain.extend_from_slice(server_ident);
    server_plain.extend_from_slice(&server_kex_plain);
    server_plain.extend_from_slice(&server_newkeys_plain);
    server_plain.extend_from_slice(server_post_clear);
    server.write_all(&server_plain).await.unwrap();
    server.flush().await.unwrap();
    let server_ident_pad_len = server
        .server_ident_padding_len()
        .expect("server ident padding length recorded");
    assert_eq!(server_ident_pad_len, 5217);
    drop(server);
    let mut s2c_wire = Vec::new();
    raw_client_io.read_to_end(&mut s2c_wire).await.unwrap();

    assert_eq!(s2c_wire.len(), 5608);
    assert_eq!(
        hex::encode(sha2::Sha256::digest(&s2c_wire)),
        "af0133b17c76cfb2ae3c96609c7e3c9cac4ce407de2bf2c4701f08857d07a912"
    );

    let (_c2s_unused, mut s2c_cipher) =
        init_obfuscator_ciphers(&obfuscator_seed, keyword).unwrap();

    // Server identification padding (plaintext + wire).
    let pad_wire = &s2c_wire[..5217];
    assert_eq!(
        hex::encode(&pad_wire[..32]),
        "24617620698a132d15bc15fa2673cf08dc30167421cbbfe12cc3b372843c1d7b"
    );
    assert_eq!(
        hex::encode(&pad_wire[pad_wire.len() - 32..]),
        "4fc63dfec773426ef8fd31b071a6f6d448e8108c8dfd7d0118ecf028e0810c3d"
    );
    assert_eq!(
        hex::encode(sha2::Sha256::digest(pad_wire)),
        "127e5b363dce1e4b4eb069b353004b5eba95be15e5f4f57299b37846ee459cf5"
    );
    let mut pad_plain = pad_wire.to_vec();
    s2c_cipher.apply_keystream(&mut pad_plain);
    assert_eq!(
        pad_plain.windows(2).filter(|w| *w == b"\r\n").count(),
        11
    );
    assert_eq!(
        hex::encode(sha2::Sha256::digest(&pad_plain)),
        "47f5bceec745d21a745644429ff5c6428d430525b4eb9dbf31e6e0d947358ce6"
    );

    // Server identification line.
    let mut off = 5217;
    let expected_server_ident_wire = bytes("25019fcf348175262fe77d6f3b6b7ddf1b");
    assert_eq!(
        &s2c_wire[off..off + expected_server_ident_wire.len()],
        expected_server_ident_wire.as_slice()
    );
    let mut server_ident_plain = expected_server_ident_wire.clone();
    s2c_cipher.apply_keystream(&mut server_ident_plain);
    assert_eq!(server_ident_plain.as_slice(), server_ident.as_slice());
    off += expected_server_ident_wire.len();

    // Server KEXINIT with extra OSSH padding (orig 4 -> transformed 129).
    let kex_start = off;
    let mut kex_hdr = [0u8; 5];
    kex_hdr.copy_from_slice(&s2c_wire[off..off + 5]);
    s2c_cipher.apply_keystream(&mut kex_hdr);
    let kex_pkt_len = u32::from_be_bytes(kex_hdr[..4].try_into().unwrap()) as usize;
    let kex_pad_len = kex_hdr[4] as usize;
    assert_eq!(kex_pad_len, 129);
    assert_eq!(kex_pad_len - 4, 125);
    assert_eq!(kex_pkt_len + 4, 151);
    let kex_wire = &s2c_wire[kex_start..kex_start + 151];
    assert_eq!(
        hex::encode(&kex_wire[..32]),
        "43726809942cc9a20d6fc377eb1e536263c38ac19f76dac31d8878876ff06cc4"
    );
    assert_eq!(
        hex::encode(sha2::Sha256::digest(kex_wire)),
        "af1ba238873354ae11c9e35e5e5fe40f5a2e76b3d44404f66723c8a6dde06971"
    );
    let mut kex_body = kex_wire[5..].to_vec();
    s2c_cipher.apply_keystream(&mut kex_body);
    let kex_payload_len = kex_pkt_len - kex_pad_len - 1;
    assert_eq!(kex_payload_len, 17);
    assert_eq!(&kex_body[..kex_payload_len], server_kex_payload.as_slice());
    off += 151;

    // Server NEWKEYS with extra OSSH padding (orig 6 -> transformed 195).
    let nk_wire = &s2c_wire[off..off + 201];
    assert_eq!(
        hex::encode(nk_wire),
        "36b527a2f8f978b8fa7fec064e69abd2844b4aa5cf8f87cc16e5c7d4bca4f855ba9de5c7aabe80d64de38c18616ed4a11385d4fffb2180eafa1d035e2548ba0fbb1e8bb14c1e2a83b7c8b395d46c54bfbd12817de6fa8aa6787312b8c2c6d232877c026dc8e26fb76509f948c2ecf577a526c94475716042fe8e3b34760ea7d0a5698d54e504f0d90e3608e053e17c048d3254cf4afd39b914157f28805fecb6340ba2f2bf9d87a433aa80f9e8d0767ca2ecae099cc033eb6bd056e6d618ef923aaef281049405559c"
    );
    let mut nk_hdr = [0u8; 5];
    nk_hdr.copy_from_slice(&nk_wire[..5]);
    s2c_cipher.apply_keystream(&mut nk_hdr);
    let nk_pkt_len = u32::from_be_bytes(nk_hdr[..4].try_into().unwrap()) as usize;
    let nk_pad_len = nk_hdr[4] as usize;
    assert_eq!(nk_pad_len, 195);
    assert_eq!(nk_pad_len - 6, 189);
    assert_eq!(nk_pkt_len + 4, 201);
    let mut nk_body = nk_wire[5..].to_vec();
    s2c_cipher.apply_keystream(&mut nk_body);
    let nk_payload_len = nk_pkt_len - nk_pad_len - 1;
    assert_eq!(nk_payload_len, 1);
    assert_eq!(&nk_body[..nk_payload_len], &[21u8]);
    off += 201;

    // Post-NEWKEYS bytes are clear text.
    let post_wire = &s2c_wire[off..];
    assert_eq!(post_wire, server_post_clear.as_slice());
    assert_eq!(
        hex::encode(post_wire),
        "504f53542d4e45574b4559532d5332432d434c454152"
    );
}
