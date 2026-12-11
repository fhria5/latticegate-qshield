//! Native (x86_64) ML-DSA-65 benchmark — same code path as the .wasm,
//! minus WASM translation. Prints one JSON object to stdout.
//! Usage: cargo run --release --bin native_bench -- <n>
use ml_dsa::{
    ExpandedSigningKey, KeyExport, KeyInit, Keypair, MlDsa65, Signature, Signer, SigningKey,
    Verifier, VerifyingKey,
};
use std::time::Instant;

fn pct(mut v: Vec<f64>, p: f64) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    if v.is_empty() { return 0.0; }
    v[((p / 100.0) * v.len() as f64) as usize % v.len()]
}

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(200);
    let seed = [7u8; 32];
    let seed_arr = ml_dsa::Seed::try_from(&seed[..]).unwrap();
    let sk = SigningKey::<MlDsa65>::new_from_slice(&seed).unwrap();
    let esk = sk.expanded_key().clone();
    let pk = sk.verifying_key();
    let pk_bytes = pk.to_bytes();
    let sk_expanded = esk.to_expanded();
    let msg = [0xABu8; 32]; // 32-byte SHA3-256 receipt hash, as in the blueprint

    // keygen-from-seed (incl. full key expansion)
    let mut t = Vec::with_capacity(n);
    for _ in 0..n {
        let s = Instant::now();
        let _ = ExpandedSigningKey::<MlDsa65>::from_seed(&seed_arr);
        t.push(s.elapsed().as_secs_f64() * 1000.0);
    }
    let keygen = (pct(t.clone(), 50.0), pct(t.clone(), 95.0), t.iter().sum::<f64>() / t.len() as f64);

    // sign with pre-expanded key (blueprint design)
    let mut t = Vec::with_capacity(n);
    let mut sigs = Vec::with_capacity(n);
    for _ in 0..n {
        let s = Instant::now();
        let sig = esk.try_sign(&msg).unwrap();
        t.push(s.elapsed().as_secs_f64() * 1000.0);
        sigs.push(sig);
    }
    let sign = (pct(t.clone(), 50.0), pct(t.clone(), 95.0), t.iter().sum::<f64>() / t.len() as f64, *t.iter().max_by(|a, b| a.partial_cmp(b).unwrap()).unwrap());

    // sign from seed (derive expanded key on every sign)
    let mut t = Vec::with_capacity(n);
    for _ in 0..n {
        let s = Instant::now();
        let e = ExpandedSigningKey::<MlDsa65>::from_seed(&seed_arr);
        let _ = e.try_sign(&msg).unwrap();
        t.push(s.elapsed().as_secs_f64() * 1000.0);
    }
    let sign_seed = (pct(t.clone(), 50.0), pct(t.clone(), 95.0), t.iter().sum::<f64>() / t.len() as f64);

    // verify
    let mut t = Vec::with_capacity(n);
    let mut ok = 0;
    for sig in &sigs {
        let s = Instant::now();
        if pk.verify(&msg, sig).is_ok() { ok += 1; }
        t.push(s.elapsed().as_secs_f64() * 1000.0);
    }
    let verify = (pct(t.clone(), 50.0), pct(t.clone(), 95.0), t.iter().sum::<f64>() / t.len() as f64);

    // tamper test: flip one bit of the last signature -> must fail
    let mut bad = sigs[0].encode();
    bad[0] ^= 1;
    let bad_sig = Signature::<MlDsa65>::decode(&bad).unwrap();
    let tamper_rejected = pk.verify(&msg, &bad_sig).is_err();
    // wrong-key test
    let other = SigningKey::<MlDsa65>::new_from_slice(&[9u8; 32]).unwrap().verifying_key();
    let wrongkey_rejected = other.verify(&msg, &sigs[0]).is_err();
    // decode round-trip of a verifying key
    let pk2 = VerifyingKey::<MlDsa65>::decode(&pk_bytes);
    let _ = pk2;

    println!("{}", serde_json::to_string(&serde_json::json!({
        "env": "native x86_64 (this sandbox), rustc 1.100.1, ml-dsa 0.1.3, deterministic signing",
        "n": n,
        "sizes": { "pk": pk_bytes.len(), "sk_expanded": sk_expanded.len(), "sig": sigs[0].encode().len(), "seed": 32 },
        "keygen_from_seed_ms": { "p50": keygen.0, "p95": keygen.1, "mean": keygen.2 },
        "sign_expanded_ms": { "p50": sign.0, "p95": sign.1, "mean": sign.2, "max": sign.3 },
        "sign_from_seed_ms": { "p50": sign_seed.0, "p95": sign_seed.1, "mean": sign_seed.2 },
        "verify_ms": { "p50": verify.0, "p95": verify.1, "mean": verify.2 },
        "verify_ok": format!("{}/{}", ok, n),
        "tamper_rejected": tamper_rejected,
        "wrongkey_rejected": wrongkey_rejected
    })).unwrap());
}
