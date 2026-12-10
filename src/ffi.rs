//! JNI-compatible FFI for Android.
//!
//! Provides a synchronous, C-ABI interface that Kotlin calls via JNA.
//! Each function takes/returns simple types (pointers, byte arrays, ints).

use crate::blob::{self, JusticeKitV0};
use crate::client::{PendingBackup, TowerConfig, TransportMode, WatchtowerClient};
use crate::wire::BlobType;
use std::ffi::c_char;
use std::sync::Mutex;
use tokio::runtime::{Builder as RtBuilder, Runtime};

/// Opaque handle to a watchtower client + tokio runtime.
struct ClientHandle {
    client: WatchtowerClient,
    rt: Runtime,
}

static HANDLE: Mutex<Option<ClientHandle>> = Mutex::new(None);

/// Route `log` output to logcat (tag "wtclient"). Safe to call every time.
fn init_logging() {
    #[cfg(target_os = "android")]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            android_logger::init_once(
                android_logger::Config::default()
                    .with_max_level(log::LevelFilter::Info)
                    .with_tag("wtclient"),
            );
        });
    }
}

/// Initialize a watchtower client and connect to the tower.
///
/// # Parameters
/// - `address`: Tower address as "host:port" (null-terminated C string)
/// - `tower_pubkey`: 33-byte compressed secp256k1 public key
/// - `client_key`: 32-byte private key
/// - `max_updates`: Max updates per session
/// - `sweep_fee_rate`: Fee rate in sat/kweight
///
/// # Returns
/// 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn wtclient_connect(
    address: *const c_char,
    tower_pubkey: *const u8,
    client_key: *const u8,
    max_updates: u16,
    sweep_fee_rate: u64,
) -> i32 {
    init_logging();
    let address = unsafe {
        if address.is_null() { return -1; }
        match std::ffi::CStr::from_ptr(address).to_str() {
            Ok(s) => s.to_string(),
            Err(_) => return -1,
        }
    };

    let tower_pubkey: [u8; 33] = unsafe {
        if tower_pubkey.is_null() { return -1; }
        let mut buf = [0u8; 33];
        std::ptr::copy_nonoverlapping(tower_pubkey, buf.as_mut_ptr(), 33);
        buf
    };

    let client_key: [u8; 32] = unsafe {
        if client_key.is_null() { return -1; }
        let mut buf = [0u8; 32];
        std::ptr::copy_nonoverlapping(client_key, buf.as_mut_ptr(), 32);
        buf
    };

    let config = TowerConfig {
        address,
        tower_pubkey,
        client_key,
        blob_type: BlobType::ALTRUIST_ANCHOR_COMMIT,
        max_updates,
        sweep_fee_rate,
        transport: TransportMode::Tcp,
    };

    let rt: Runtime = match RtBuilder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(_) => return -1,
    };

    let mut client = WatchtowerClient::new(config);
    let result = rt.block_on(client.connect());

    match result {
        Ok(()) => {
            let mut handle = HANDLE.lock().unwrap();
            *handle = Some(ClientHandle { client, rt });
            0
        }
        Err(e) => {
            log::error!("wtclient_connect failed: {}", e);
            -1
        }
    }
}

/// Send a single backup to the tower.
///
/// # Parameters
/// - `breach_txid`: 32-byte breach transaction ID
/// - `rev_pubkey`: 33-byte revocation pubkey
/// - `local_delay_pubkey`: 33-byte local delay pubkey
/// - `csv_delay`: CSV delay value
/// - `sweep_addr`: sweep address bytes
/// - `sweep_addr_len`: length of sweep address
/// - `to_local_sig`: 64-byte to_local signature
/// - `to_remote_pubkey`: 33-byte to_remote pubkey
/// - `to_remote_sig`: 64-byte to_remote signature
///
/// # Returns
/// 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn wtclient_send_backup(
    breach_txid: *const u8,
    rev_pubkey: *const u8,
    local_delay_pubkey: *const u8,
    csv_delay: u32,
    sweep_addr: *const u8,
    sweep_addr_len: u32,
    to_local_sig: *const u8,
    to_remote_pubkey: *const u8,
    to_remote_sig: *const u8,
) -> i32 {
    init_logging();
    // Safety: all pointers must be valid
    if breach_txid.is_null() || rev_pubkey.is_null() || local_delay_pubkey.is_null()
        || sweep_addr.is_null() || to_local_sig.is_null()
        || to_remote_pubkey.is_null() || to_remote_sig.is_null()
    {
        return -1;
    }

    let breach_txid: [u8; 32] = unsafe {
        let mut buf = [0u8; 32];
        std::ptr::copy_nonoverlapping(breach_txid, buf.as_mut_ptr(), 32);
        buf
    };

    let justice_kit = unsafe {
        let mut rev = [0u8; 33];
        std::ptr::copy_nonoverlapping(rev_pubkey, rev.as_mut_ptr(), 33);

        let mut ldp = [0u8; 33];
        std::ptr::copy_nonoverlapping(local_delay_pubkey, ldp.as_mut_ptr(), 33);

        let sweep_len = sweep_addr_len as usize;
        let mut sweep = vec![0u8; sweep_len];
        std::ptr::copy_nonoverlapping(sweep_addr, sweep.as_mut_ptr(), sweep_len);

        let mut tls = [0u8; 64];
        std::ptr::copy_nonoverlapping(to_local_sig, tls.as_mut_ptr(), 64);

        let mut trp = [0u8; 33];
        std::ptr::copy_nonoverlapping(to_remote_pubkey, trp.as_mut_ptr(), 33);

        let mut trs = [0u8; 64];
        std::ptr::copy_nonoverlapping(to_remote_sig, trs.as_mut_ptr(), 64);

        JusticeKitV0 {
            revocation_pubkey: rev,
            local_delay_pubkey: ldp,
            csv_delay,
            sweep_address: sweep,
            to_local_sig: tls,
            to_remote_pubkey: trp,
            to_remote_sig: trs,
        }
    };

    let backup = PendingBackup {
        breach_txid,
        justice_kit,
    };

    let mut handle = HANDLE.lock().unwrap();
    let h = match handle.as_mut() {
        Some(h) => h,
        None => return -1,
    };

    match h.rt.block_on(h.client.send_backup(&backup)) {
        Ok(()) => 0,
        Err(e) => {
            log::error!("wtclient_send_backup failed: {}", e);
            -1
        }
    }
}

/// Disconnect from the tower and clean up.
#[no_mangle]
pub extern "C" fn wtclient_disconnect() {
    init_logging();
    let mut handle = HANDLE.lock().unwrap();
    *handle = None;
}

/// Check if client is connected.
///
/// Returns 1 if connected, 0 if not.
#[no_mangle]
pub extern "C" fn wtclient_is_connected() -> i32 {
    init_logging();
    let handle = HANDLE.lock().unwrap();
    match handle.as_ref() {
        Some(h) if h.client.is_connected() => 1,
        _ => 0,
    }
}

/// Get remaining update slots.
///
/// Returns remaining count, or -1 if not connected.
#[no_mangle]
pub extern "C" fn wtclient_remaining_updates() -> i32 {
    init_logging();
    let handle = HANDLE.lock().unwrap();
    match handle.as_ref() {
        Some(h) => match h.client.remaining_updates() {
            Some(n) => n as i32,
            None => -1,
        },
        None => -1,
    }
}

/// Test connection to a watchtower (handshake + Init only, no session).
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn wtclient_test_connection(
    address: *const c_char,
    tower_pubkey: *const u8,
    client_key: *const u8,
) -> i32 {
    init_logging();
    let address = unsafe {
        if address.is_null() { return -1; }
        match std::ffi::CStr::from_ptr(address).to_str() {
            Ok(s) => s.to_string(),
            Err(_) => return -1,
        }
    };

    let tower_pubkey: [u8; 33] = unsafe {
        if tower_pubkey.is_null() { return -1; }
        let mut buf = [0u8; 33];
        std::ptr::copy_nonoverlapping(tower_pubkey, buf.as_mut_ptr(), 33);
        buf
    };

    let client_key: [u8; 32] = unsafe {
        if client_key.is_null() { return -1; }
        let mut buf = [0u8; 32];
        std::ptr::copy_nonoverlapping(client_key, buf.as_mut_ptr(), 32);
        buf
    };

    let config = TowerConfig {
        address,
        tower_pubkey,
        client_key,
        blob_type: BlobType::ALTRUIST_ANCHOR_COMMIT,
        max_updates: 1,
        sweep_fee_rate: 2500,
        transport: TransportMode::Tcp,
    };

    let rt: Runtime = match RtBuilder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(_) => return -1,
    };

    // Just open a connection (handshake + Init), then drop it
    let client = WatchtowerClient::new(config);
    match rt.block_on(client.test_connection()) {
        Ok(()) => 0,
        Err(e) => {
            log::error!("wtclient_test_connection failed: {}", e);
            -1
        }
    }
}

/// Test connection to a watchtower via Tor (handshake + Init only).
/// Returns 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn wtclient_test_connection_tor(
    onion_address: *const c_char,
    tower_pubkey: *const u8,
    client_key: *const u8,
    state_dir: *const c_char,
    cache_dir: *const c_char,
) -> i32 {
    init_logging();
    let onion_address = unsafe {
        if onion_address.is_null() { return -1; }
        match std::ffi::CStr::from_ptr(onion_address).to_str() {
            Ok(s) => s.to_string(),
            Err(_) => return -1,
        }
    };

    let state_dir_str = unsafe {
        if state_dir.is_null() { return -1; }
        match std::ffi::CStr::from_ptr(state_dir).to_str() {
            Ok(s) => s.to_string(),
            Err(_) => return -1,
        }
    };

    let cache_dir_str = unsafe {
        if cache_dir.is_null() { return -1; }
        match std::ffi::CStr::from_ptr(cache_dir).to_str() {
            Ok(s) => s.to_string(),
            Err(_) => return -1,
        }
    };

    let tower_pubkey: [u8; 33] = unsafe {
        if tower_pubkey.is_null() { return -1; }
        let mut buf = [0u8; 33];
        std::ptr::copy_nonoverlapping(tower_pubkey, buf.as_mut_ptr(), 33);
        buf
    };

    let client_key: [u8; 32] = unsafe {
        if client_key.is_null() { return -1; }
        let mut buf = [0u8; 32];
        std::ptr::copy_nonoverlapping(client_key, buf.as_mut_ptr(), 32);
        buf
    };

    let config = TowerConfig {
        address: onion_address,
        tower_pubkey,
        client_key,
        blob_type: BlobType::ALTRUIST_ANCHOR_COMMIT,
        max_updates: 1,
        sweep_fee_rate: 2500,
        transport: TransportMode::Tor {
            state_dir: state_dir_str,
            cache_dir: cache_dir_str,
        },
    };

    let rt: Runtime = match RtBuilder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(_) => return -1,
    };

    let client = WatchtowerClient::new(config);
    match rt.block_on(client.test_connection()) {
        Ok(()) => 0,
        Err(e) => {
            log::error!("wtclient_test_connection_tor failed: {}", e);
            -1
        }
    }
}

// ── Arti SOCKS5 Proxy ────────────────────────────────────────────────

/// Start the Arti SOCKS5 proxy on 127.0.0.1:<port>.
///
/// All traffic (bitcoind, HTTP, watchtower) routes through this single proxy.
/// Bootstraps Tor on first call, reuses cached consensus on subsequent calls.
///
/// # Parameters
/// - `state_dir`: Persistent Tor state directory (null-terminated C string)
/// - `cache_dir`: Tor cache directory (null-terminated C string)
/// - `port`: SOCKS5 listen port (e.g. 9050)
///
/// # Returns
/// 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn arti_start_socks(
    state_dir: *const c_char,
    cache_dir: *const c_char,
    port: u16,
) -> i32 {
    init_logging();
    let state_dir_str = unsafe {
        if state_dir.is_null() { return -1; }
        match std::ffi::CStr::from_ptr(state_dir).to_str() {
            Ok(s) => s.to_string(),
            Err(_) => return -1,
        }
    };
    let cache_dir_str = unsafe {
        if cache_dir.is_null() { return -1; }
        match std::ffi::CStr::from_ptr(cache_dir).to_str() {
            Ok(s) => s.to_string(),
            Err(_) => return -1,
        }
    };

    match crate::socks::start(&state_dir_str, &cache_dir_str, port) {
        Ok(()) => 0,
        Err(e) => {
            log::error!("arti_start_socks failed: {}", e);
            -1
        }
    }
}

/// Stop the Arti SOCKS5 proxy.
///
/// # Returns
/// 0 on success, -1 if not running.
#[no_mangle]
pub extern "C" fn arti_stop_socks() -> i32 {
    init_logging();
    if !crate::socks::is_running() {
        return -1;
    }
    crate::socks::stop();
    0
}

/// Check if the Arti SOCKS5 proxy is running.
///
/// # Returns
/// 1 if running, 0 if not.
#[no_mangle]
pub extern "C" fn arti_is_running() -> i32 {
    init_logging();
    if crate::socks::is_running() { 1 } else { 0 }
}

/// Connect to a watchtower via the shared SOCKS5 proxy.
///
/// The SOCKS proxy must be started first via arti_start_socks().
/// This is the preferred method for .onion connections (replaces wtclient_connect_tor).
///
/// # Parameters
/// - `address`: Tower address as "host:port" or ".onion:port" (null-terminated C string)
/// - `tower_pubkey`: 33-byte compressed secp256k1 public key
/// - `client_key`: 32-byte private key
/// - `max_updates`: Max updates per session
/// - `sweep_fee_rate`: Fee rate in sat/kweight
/// - `proxy_addr`: SOCKS5 proxy address as "host:port" (null-terminated C string)
///
/// # Returns
/// 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn wtclient_connect_socks(
    address: *const c_char,
    tower_pubkey: *const u8,
    client_key: *const u8,
    max_updates: u16,
    sweep_fee_rate: u64,
    proxy_addr: *const c_char,
) -> i32 {
    init_logging();
    let address = unsafe {
        if address.is_null() { return -1; }
        match std::ffi::CStr::from_ptr(address).to_str() {
            Ok(s) => s.to_string(),
            Err(_) => return -1,
        }
    };

    let proxy_addr_str = unsafe {
        if proxy_addr.is_null() { return -1; }
        match std::ffi::CStr::from_ptr(proxy_addr).to_str() {
            Ok(s) => s.to_string(),
            Err(_) => return -1,
        }
    };

    let tower_pubkey: [u8; 33] = unsafe {
        if tower_pubkey.is_null() { return -1; }
        let mut buf = [0u8; 33];
        std::ptr::copy_nonoverlapping(tower_pubkey, buf.as_mut_ptr(), 33);
        buf
    };

    let client_key: [u8; 32] = unsafe {
        if client_key.is_null() { return -1; }
        let mut buf = [0u8; 32];
        std::ptr::copy_nonoverlapping(client_key, buf.as_mut_ptr(), 32);
        buf
    };

    let config = TowerConfig {
        address,
        tower_pubkey,
        client_key,
        blob_type: BlobType::ALTRUIST_ANCHOR_COMMIT,
        max_updates,
        sweep_fee_rate,
        transport: TransportMode::Socks { proxy_addr: proxy_addr_str },
    };

    let rt: Runtime = match RtBuilder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(_) => return -1,
    };

    let mut client = WatchtowerClient::new(config);
    let result = rt.block_on(client.connect());

    match result {
        Ok(()) => {
            let mut handle = HANDLE.lock().unwrap();
            *handle = Some(ClientHandle { client, rt });
            0
        }
        Err(e) => {
            log::error!("wtclient_connect_socks failed: {}", e);
            -1
        }
    }
}

/// Connect to a watchtower via embedded Tor (.onion address).
/// LEGACY: Prefer wtclient_connect_socks() with a running SOCKS proxy.
///
/// # Parameters
/// - `onion_address`: Tower .onion:port address (null-terminated C string)
/// - `tower_pubkey`: 33-byte compressed secp256k1 public key
/// - `client_key`: 32-byte private key
/// - `max_updates`: Max updates per session
/// - `sweep_fee_rate`: Fee rate in sat/kweight
/// - `state_dir`: Tor state directory path (null-terminated C string)
/// - `cache_dir`: Tor cache directory path (null-terminated C string)
///
/// # Returns
/// 0 on success, -1 on error.
#[no_mangle]
pub extern "C" fn wtclient_connect_tor(
    onion_address: *const c_char,
    tower_pubkey: *const u8,
    client_key: *const u8,
    max_updates: u16,
    sweep_fee_rate: u64,
    state_dir: *const c_char,
    cache_dir: *const c_char,
) -> i32 {
    init_logging();
    let onion_address = unsafe {
        if onion_address.is_null() { return -1; }
        match std::ffi::CStr::from_ptr(onion_address).to_str() {
            Ok(s) => s.to_string(),
            Err(_) => return -1,
        }
    };

    let state_dir_str = unsafe {
        if state_dir.is_null() { return -1; }
        match std::ffi::CStr::from_ptr(state_dir).to_str() {
            Ok(s) => s.to_string(),
            Err(_) => return -1,
        }
    };

    let cache_dir_str = unsafe {
        if cache_dir.is_null() { return -1; }
        match std::ffi::CStr::from_ptr(cache_dir).to_str() {
            Ok(s) => s.to_string(),
            Err(_) => return -1,
        }
    };

    let tower_pubkey: [u8; 33] = unsafe {
        if tower_pubkey.is_null() { return -1; }
        let mut buf = [0u8; 33];
        std::ptr::copy_nonoverlapping(tower_pubkey, buf.as_mut_ptr(), 33);
        buf
    };

    let client_key: [u8; 32] = unsafe {
        if client_key.is_null() { return -1; }
        let mut buf = [0u8; 32];
        std::ptr::copy_nonoverlapping(client_key, buf.as_mut_ptr(), 32);
        buf
    };

    let config = TowerConfig {
        address: onion_address,
        tower_pubkey,
        client_key,
        blob_type: BlobType::ALTRUIST_ANCHOR_COMMIT,
        max_updates,
        sweep_fee_rate,
        transport: TransportMode::Tor {
            state_dir: state_dir_str,
            cache_dir: cache_dir_str,
        },
    };

    let rt: Runtime = match RtBuilder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(_) => return -1,
    };

    let mut client = WatchtowerClient::new(config);
    let result = rt.block_on(client.connect());

    match result {
        Ok(()) => {
            let mut handle = HANDLE.lock().unwrap();
            *handle = Some(ClientHandle { client, rt });
            0
        }
        Err(e) => {
            log::error!("wtclient_connect_tor failed: {}", e);
            -1
        }
    }
}
