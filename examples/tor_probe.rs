//! Bootstrap the embedded Tor client and do a handshake-only connection to a tower.
//! Usage: cargo run --example tor_probe -- <onion:port> <tower pubkey hex> <state dir>
use ldk_watchtower_client::client::TransportMode;
use ldk_watchtower_client::{BlobType, TowerConfig, WatchtowerClient};

fn main() {
    // Same kind of runtime the Android FFI uses
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(run());
}

async fn run() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args: Vec<String> = std::env::args().collect();
    let pk = hex::decode(&args[2]).expect("pubkey hex");
    let mut tower_pubkey = [0u8; 33];
    tower_pubkey.copy_from_slice(&pk);
    let dir = &args[3];
    let config = TowerConfig {
        address: args[1].clone(),
        tower_pubkey,
        client_key: [0x11; 32],
        blob_type: BlobType::ALTRUIST_ANCHOR_COMMIT,
        max_updates: 1024,
        sweep_fee_rate: 2500,
        transport: TransportMode::Tor { state_dir: format!("{dir}/state"), cache_dir: format!("{dir}/cache") },
    };
    let started = std::time::Instant::now();
    let mut client = WatchtowerClient::new(config);
    match tokio::time::timeout(std::time::Duration::from_secs(240), client.connect()).await {
        Ok(Ok(())) => println!("RESULT ok after {:?}", started.elapsed()),
        Ok(Err(e)) => println!("RESULT error after {:?}: {e}", started.elapsed()),
        Err(_) => println!("RESULT timeout after {:?}", started.elapsed()),
    }
}
