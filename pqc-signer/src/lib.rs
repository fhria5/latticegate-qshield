//! ML-DSA-65 (FIPS 204) receipt signer — LatticeGate Phase 0.
//! Plain C ABI, no wasm-bindgen, no JS imports: the .wasm runs from Node
//! with raw linear-memory access, and from a Worker the same way.
//!
//! Key model (FIPS 204 sizes): seed 32 B, expanded secret key 4032 B,
//! public key 1952 B, signature 3309 B. Signing is the deterministic
//! ML-DSA variant (the `Signer` impl for `ExpandedSigningKey` in
//! ml-dsa 0.1.3). Hedged/randomized signing needs getrandom+wasm_js and
//! is NOT measured here — see FASE0-REPORT.md.
//!
//! NOTE (finding, not a bug in this file): ml-dsa 0.1.3 deprecates the
//! 4032-byte expanded-key form (`from_expanded`/`to_expanded`) in favour
//! of the 32-byte seed (`ExpandedSigningKey::from_seed`). The blueprint's
//! `sign_receipt(hash, secret_key)` API assumes the expanded form. Both
//! paths are exported here so Fase 0 can measure the cost difference:
//! `sign_receipt` (pre-expanded key, blueprint design) vs
//! `sign_receipt_seed` (derive expanded key from seed on every sign).
#![no_std]

use core::alloc::{GlobalAlloc, Layout};
use core::convert::TryFrom;
use core::sync::atomic::{AtomicBool, Ordering};
use linked_list_allocator::LockedHeap;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes,
    KeyExport, KeyInit, Keypair, MlDsa65, Signature, Signer, SigningKey, Verifier, VerifyingKey,
};
use sha3::{Digest, Sha3_256};

pub const PK_LEN: usize = 1952;
pub const SK_LEN: usize = 4032;
pub const SIG_LEN: usize = 3309;
pub const SEED_LEN: usize = 32;
pub const HASH_LEN: usize = 32;

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // NEVER spin: a trap is catchable by the host (Node / Worker) and
    // surfaces as an error instead of burning CPU until the CPU limit.
    #[cfg(target_arch = "wasm32")]
    core::arch::wasm32::unreachable();
    #[cfg(not(target_arch = "wasm32"))]
    loop {}
}

// --- Heap: 1 MiB static arena managed by linked_list_allocator, which
// REUSES freed blocks. (Fase 0 finding: the first version used a bump
// allocator with no-op free, so every Box inside ml-dsa permanently
// consumed arena; after ~6 signs the arena exhausted, allocation failed,
// the panic handler spun forever at 100% CPU, and the bench hung.
// A Worker isolate would have burned its whole CPU budget the same way.)
static mut ARENA: [u8; 1 << 20] = [0; 1 << 20];
static HEAP_INIT: AtomicBool = AtomicBool::new(false);

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();

fn ensure_heap() {
    if !HEAP_INIT.swap(true, Ordering::SeqCst) {
        unsafe {
            ALLOCATOR
                .lock()
                .init(core::ptr::addr_of_mut!(ARENA) as *mut u8, 1 << 20);
        }
    }
}

/// SHA3-256(data) -> 32 bytes at out_ptr.
#[no_mangle]
pub extern "C" fn sha3_256(data_ptr: *const u8, data_len: usize, out_ptr: *mut u8) {
    ensure_heap();
    let data = unsafe { core::slice::from_raw_parts(data_ptr, data_len) };
    let hash = Sha3_256::digest(data);
    let out = unsafe { core::slice::from_raw_parts_mut(out_ptr, HASH_LEN) };
    out.copy_from_slice(&hash);
}

/// Keygen from a 32-byte seed. Writes SK_LEN bytes at sk_ptr, PK_LEN at pk_ptr.
#[no_mangle]
pub extern "C" fn keygen_from_seed(seed_ptr: *const u8, sk_ptr: *mut u8, pk_ptr: *mut u8) -> i32 {
    ensure_heap();
    let seed = unsafe { core::slice::from_raw_parts(seed_ptr, SEED_LEN) };
    let sk = match SigningKey::<MlDsa65>::new_from_slice(seed) {
        Ok(k) => k,
        Err(_) => return 0,
    };
    let sk_out = unsafe { core::slice::from_raw_parts_mut(sk_ptr, SK_LEN) };
    sk_out.copy_from_slice(sk.expanded_key().to_expanded().as_slice());
    let pk_out = unsafe { core::slice::from_raw_parts_mut(pk_ptr, PK_LEN) };
    pk_out.copy_from_slice(sk.verifying_key().to_bytes().as_slice());
    1
}

fn sign_with_expanded(esk: &ExpandedSigningKey<MlDsa65>, msg: &[u8], sig_ptr: *mut u8) -> i32 {
    let sig = match esk.try_sign(msg) {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let out = unsafe { core::slice::from_raw_parts_mut(sig_ptr, SIG_LEN) };
    out.copy_from_slice(sig.encode().as_slice());
    1
}

/// Sign `msg` with the 4032-byte expanded secret key at sk_ptr (blueprint design).
/// Writes SIG_LEN bytes at sig_ptr. Returns 1 on success, 0 on bad key.
#[no_mangle]
pub extern "C" fn sign_receipt(msg_ptr: *const u8, msg_len: usize, sk_ptr: *const u8, sig_ptr: *mut u8) -> i32 {
    ensure_heap();
    let msg = unsafe { core::slice::from_raw_parts(msg_ptr, msg_len) };
    let sk_bytes = unsafe { core::slice::from_raw_parts(sk_ptr, SK_LEN) };
    let enc = match ExpandedSigningKeyBytes::<MlDsa65>::try_from(sk_bytes) {
        Ok(e) => e,
        Err(_) => return 0,
    };
    // Deprecated in ml-dsa 0.1.3; can panic on malformed keys (see report).
    #[allow(deprecated)]
    let esk = ExpandedSigningKey::<MlDsa65>::from_expanded(&enc);
    sign_with_expanded(&esk, msg, sig_ptr)
}

/// Sign `msg`, deriving the expanded key from a 32-byte seed on every call.
/// Writes SIG_LEN bytes at sig_ptr. Returns 1 on success, 0 on bad seed.
#[no_mangle]
pub extern "C" fn sign_receipt_seed(seed_ptr: *const u8, msg_ptr: *const u8, msg_len: usize, sig_ptr: *mut u8) -> i32 {
    ensure_heap();
    let seed = unsafe { core::slice::from_raw_parts(seed_ptr, SEED_LEN) };
    let seed_arr = match ml_dsa::Seed::try_from(seed) {
        Ok(a) => a,
        Err(_) => return 0,
    };
    let esk = ExpandedSigningKey::<MlDsa65>::from_seed(&seed_arr);
    let msg = unsafe { core::slice::from_raw_parts(msg_ptr, msg_len) };
    sign_with_expanded(&esk, msg, sig_ptr)
}

/// Verify. Returns 1 if valid, 0 otherwise (incl. malformed key/signature).
#[no_mangle]
pub extern "C" fn verify_receipt(msg_ptr: *const u8, msg_len: usize, sig_ptr: *const u8, pk_ptr: *const u8) -> i32 {
    ensure_heap();
    let msg = unsafe { core::slice::from_raw_parts(msg_ptr, msg_len) };
    let sig_bytes = unsafe { core::slice::from_raw_parts(sig_ptr, SIG_LEN) };
    let pk_bytes = unsafe { core::slice::from_raw_parts(pk_ptr, PK_LEN) };
    let pk_enc = match EncodedVerifyingKey::<MlDsa65>::try_from(pk_bytes) {
        Ok(e) => e,
        Err(_) => return 0,
    };
    let pk = VerifyingKey::<MlDsa65>::decode(&pk_enc);
    let sig_enc = match EncodedSignature::<MlDsa65>::try_from(sig_bytes) {
        Ok(e) => e,
        Err(_) => return 0,
    };
    let sig = match Signature::<MlDsa65>::decode(&sig_enc) {
        Some(s) => s,
        None => return 0,
    };
    match pk.verify(msg, &sig) {
        Ok(()) => 1,
        Err(_) => 0,
    }
}

/// Heap pointer for the Node harness (writes go through this).
#[no_mangle]
pub extern "C" fn alloc(size: usize) -> *mut u8 {
    ensure_heap();
    unsafe { ALLOCATOR.alloc(Layout::from_size_align(size, 8).unwrap_or(Layout::new::<u8>())) }
}
