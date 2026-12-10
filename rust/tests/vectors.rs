//! The shared signature-layer vectors (`../vectors/jws.json`), which the Go verifier must pass too: the same tokens, the same key set, the same verdicts.

use meddleware_identity::error::Error;
use meddleware_identity::jwk::JwkSet;
use meddleware_identity::jwt::{Algorithm, open};

/// The shared refusal vocabulary of the vectors, for a Rust error.
fn code(e: &Error) -> &'static str {
    match e {
        Error::Malformed => "malformed",
        Error::Algorithm => "algorithm",
        Error::Key => "key",
        Error::Signature => "signature",
        _ => "other",
    }
}

/// The algorithm a vector's allow-list names.
fn algorithm(name: &str) -> Algorithm {
    match name {
        "RS256" => Algorithm::Rs256,
        "ES256" => Algorithm::Es256,
        "EdDSA" => Algorithm::EdDsa,
        other => panic!("unknown algorithm {other}"),
    }
}

/// Every vector gives the verdict (and, for a refusal, the code) the file states.
#[test]
fn the_shared_vectors_give_the_same_verdicts() {
    let raw =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/jws.json")).expect("vectors/jws.json");
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
    // The key set the provider would publish: the vectors' `keys` array under `keys`.
    let keys =
        JwkSet::parse(serde_json::json!({ "keys": doc["keys"] }).to_string().as_bytes()).expect("the key set parses");
    let vectors = doc["vectors"].as_array().expect("vectors");
    assert!(vectors.len() >= 20, "only {} vectors", vectors.len());
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let algorithms: Vec<Algorithm> =
            v["algorithms"].as_array().unwrap().iter().map(|a| algorithm(a.as_str().unwrap())).collect();
        let result = open(v["token"].as_str().unwrap(), &keys, &algorithms);
        match (v["verdict"].as_str().unwrap(), result) {
            ("ok", Ok(_)) => {}
            ("ok", Err(e)) => panic!("{name}: refused ({}), want ok", code(&e)),
            ("reject", Ok(_)) => panic!("{name}: accepted, want reject with {}", v["code"]),
            ("reject", Err(e)) => assert_eq!(code(&e), v["code"].as_str().unwrap(), "{name}: wrong refusal code"),
            (other, _) => panic!("{name}: unknown verdict {other}"),
        }
    }
}
