use mithril_pqc::*;
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/v1.json");
    serde_json::from_str(&std::fs::read_to_string(p).expect("vectors/v1.json")).unwrap()
}
fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}
fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}
fn code<T>(r: Result<T>) -> &'static str {
    match r {
        Ok(_) => "accepted",
        Err(e) => e.code(),
    }
}

#[test]
fn positive_vectors_are_byte_exact() {
    let v = vectors();
    assert_eq!(v["spec_version"], SPEC_VERSION);
    for t in v["vectors"].as_array().unwrap() {
        let name = s(&t["name"]);
        let kp = KeyPair::from_seed(&h(&t["secret_key"])).unwrap();
        assert_eq!(
            to_hex(kp.public_key().as_bytes()),
            s(&t["public_key"]),
            "{name}"
        );
        assert_eq!(
            kp.public_key().fingerprint_hex(),
            s(&t["fingerprint"]),
            "{name}"
        );
        let eseed: [u8; 64] = h(&t["eseed"]).try_into().unwrap();
        let kem = kem_encapsulate_deterministic(kp.public_key(), &eseed).unwrap();
        assert_eq!(
            to_hex(&kem.kem_ciphertext),
            s(&t["kem_ciphertext"]),
            "{name}"
        );
        assert_eq!(
            to_hex(&kem.shared_secret[..]),
            s(&t["kem_shared_secret"]),
            "{name}"
        );
        let ss = kem_decapsulate(&h(&t["kem_ciphertext"]), kp.secret_key()).unwrap();
        assert_eq!(to_hex(&ss[..]), s(&t["kem_shared_secret"]));
        let env = seal_deterministic(&h(&t["plaintext"]), &h(&t["aad"]), kp.public_key(), &eseed)
            .unwrap();
        assert_eq!(to_hex(&env), s(&t["envelope"]), "{name}");
        assert_eq!(
            open(&h(&t["envelope"]), &h(&t["aad"]), kp.secret_key()).unwrap(),
            h(&t["plaintext"])
        );
        let json = serde_json::to_string(&t["envelope_json"]).unwrap();
        assert_eq!(
            open_json(&json, &h(&t["aad"]), kp.secret_key()).unwrap(),
            h(&t["plaintext"])
        );
        let mine: Value = serde_json::from_str(&envelope_to_json(&env).unwrap()).unwrap();
        assert_eq!(mine, t["envelope_json"]);
    }
}

#[test]
fn negative_open() {
    let v = vectors();
    for n in v["negative_open"].as_array().unwrap() {
        let sk = SecretKey::from_bytes(&h(&n["secret_key"])).unwrap();
        assert_eq!(
            code(open(&h(&n["envelope"]), &h(&n["aad"]), &sk)),
            s(&n["error"]),
            "{}",
            s(&n["name"])
        );
    }
}

#[test]
fn negative_open_json() {
    let v = vectors();
    for n in v["negative_open_json"].as_array().unwrap() {
        let sk = SecretKey::from_bytes(&h(&n["secret_key"])).unwrap();
        assert_eq!(
            code(open_json(s(&n["json"]), &h(&n["aad"]), &sk)),
            s(&n["error"]),
            "{}",
            s(&n["name"])
        );
    }
}

#[test]
fn negative_seal() {
    let v = vectors();
    for n in v["negative_seal"].as_array().unwrap() {
        let r = PublicKey::from_bytes(&h(&n["public_key"])).and_then(|pk| seal(b"x", b"", &pk));
        assert_eq!(code(r), s(&n["error"]), "{}", s(&n["name"]));
    }
}

#[test]
fn random_round_trip() {
    let kp = generate_key_pair();
    let a = seal(b"secret", b"ctx", kp.public_key()).unwrap();
    let b = encapsulate(b"secret", b"ctx", kp.public_key()).unwrap();
    assert_ne!(a, b);
    assert_eq!(
        a.len(),
        HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH + 6 + TAG_LENGTH
    );
    assert_eq!(open(&a, b"ctx", kp.secret_key()).unwrap(), b"secret");
    assert_eq!(decapsulate(&b, b"ctx", kp.secret_key()).unwrap(), b"secret");
    let j = seal_json(b"secret", b"ctx", kp.public_key()).unwrap();
    assert_eq!(open_json(&j, b"ctx", kp.secret_key()).unwrap(), b"secret");
    assert_eq!(kp.secret_key().public_key(), *kp.public_key());
}

#[test]
fn bit_flips_rejected() {
    let kp = generate_key_pair();
    let env = seal(b"bitflip", b"a", kp.public_key()).unwrap();
    for i in (0..env.len()).step_by(7) {
        let mut e = env.clone();
        e[i] ^= 1 << (i % 8);
        assert!(open(&e, b"a", kp.secret_key()).is_err(), "byte {i}");
    }
}

#[test]
fn key_lengths() {
    assert_eq!(code(SecretKey::from_bytes(&[0u8; 31])), "invalid_key");
    assert_eq!(code(PublicKey::from_bytes(&[0u8; 1215])), "invalid_key");
    assert_eq!(
        format!("{:?}", SecretKey::from_bytes(&[7u8; 32]).unwrap()),
        "SecretKey(..)"
    );
}

#[test]
fn base64url_strict() {
    assert_eq!(base64url_encode(b"foob"), "Zm9vYg");
    assert_eq!(base64url_decode("Zm9vYg").unwrap(), b"foob");
    assert!(base64url_decode("Zm9vYh").is_err());
    assert!(base64url_decode("Zm9vYg==").is_err());
}

#[test]
fn xwing_draft_11_vectors() {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vectors/xwing-draft-11.json"
    );
    let x: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let vs = x["vectors"].as_array().unwrap();
    assert_eq!(vs.len(), 3);
    for v in vs {
        let sk = SecretKey::from_bytes(&h(&v["sk"])).unwrap();
        assert_eq!(to_hex(sk.public_key().as_bytes()), s(&v["pk"]));
        let pk = PublicKey::from_bytes(&h(&v["pk"])).unwrap();
        let eseed: [u8; 64] = h(&v["eseed"]).try_into().unwrap();
        let r = kem_encapsulate_deterministic(&pk, &eseed).unwrap();
        assert_eq!(to_hex(&r.kem_ciphertext), s(&v["ct"]));
        assert_eq!(to_hex(&r.shared_secret[..]), s(&v["ss"]));
        assert_eq!(
            to_hex(&kem_decapsulate(&h(&v["ct"]), &sk).unwrap()[..]),
            s(&v["ss"])
        );
    }
}
