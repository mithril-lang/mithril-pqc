//! Cross-language interop driver (see interop/README.md).
//!   cargo run --example interop -- seal <dir> | open <dir>
use mithril_pqc::*;
use serde_json::{json, Value};
use std::{env, fs, path::Path, process::exit};

fn main() {
    let args: Vec<String> = env::args().collect();
    let (cmd, dir) = (args.get(1).map(String::as_str), args.get(2).map(Path::new));
    let v: Value = serde_json::from_str(
        &fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/v1.json")).unwrap(),
    )
    .unwrap();
    let key = &v["vectors"][1];
    let h = |x: &Value| hex::decode(x.as_str().unwrap()).unwrap();
    let pk = PublicKey::from_bytes(&h(&key["public_key"])).unwrap();
    let sk = SecretKey::from_bytes(&h(&key["secret_key"])).unwrap();
    match (cmd, dir) {
        (Some("seal"), Some(dir)) => {
            let msgs = ["", "a", "interop from rust", &"x".repeat(1000), "鍵 🔑"];
            let out: Vec<Value> = msgs
                .iter()
                .enumerate()
                .map(|(i, m)| {
                    let aad = if i % 2 == 1 {
                        format!("aad-{i}")
                    } else {
                        String::new()
                    };
                    json!({
                        "plaintext": to_hex(m.as_bytes()),
                        "aad": to_hex(aad.as_bytes()),
                        "envelope": to_hex(&seal(m.as_bytes(), aad.as_bytes(), &pk).unwrap()),
                        "envelope_json": seal_json(m.as_bytes(), aad.as_bytes(), &pk).unwrap(),
                    })
                })
                .collect();
            let doc = json!({"lang": "rust", "public_key_fingerprint": pk.fingerprint_hex(), "messages": out});
            fs::write(
                dir.join("rust.json"),
                serde_json::to_string_pretty(&doc).unwrap(),
            )
            .unwrap();
            println!("rust: sealed {} messages", msgs.len());
        }
        (Some("open"), Some(dir)) => {
            let mut fail = 0;
            let mut files: Vec<_> = fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.extension().is_some_and(|e| e == "json"))
                .collect();
            files.sort();
            for f in files {
                let doc: Value = serde_json::from_str(&fs::read_to_string(&f).unwrap()).unwrap();
                let msgs = doc["messages"].as_array().unwrap();
                let mut ok = 0;
                for m in msgs {
                    let pt = h(&m["plaintext"]);
                    let a = open(&h(&m["envelope"]), &h(&m["aad"]), &sk);
                    let b = open_json(m["envelope_json"].as_str().unwrap(), &h(&m["aad"]), &sk);
                    if a.as_deref() == Ok(&pt[..]) && b.as_deref() == Ok(&pt[..]) {
                        ok += 1
                    } else {
                        fail += 1;
                        eprintln!("rust: {}: {:?} {:?}", f.display(), a.err(), b.err());
                    }
                }
                println!(
                    "rust opened {}: {ok}/{}",
                    doc["lang"].as_str().unwrap(),
                    msgs.len()
                );
            }
            exit(if fail > 0 { 1 } else { 0 });
        }
        _ => {
            eprintln!("usage: interop seal|open <dir>");
            exit(2);
        }
    }
}
