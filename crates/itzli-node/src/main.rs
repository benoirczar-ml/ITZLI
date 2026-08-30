use axum::{extract::{Query, State}, http::StatusCode, response::Json, routing::{get, post}, Router};
use clap::Parser;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Arc};
use tokio::sync::RwLock;
use tower_http::cors::CorsLayer;

use itzli_config::Config;
use itzli_ink::{Itzli, NoteLog};

#[derive(Parser, Debug)]
#[command(name = "itzli-node", about = "ITZLI regtest node — --config config/itzli-regtest.toml (18232) or --config config/itzli-testnet.toml (18233)")]
struct Args {
    #[arg(long, default_value = "config/itzli-regtest.toml")]
    config: String,
}

#[derive(Clone)]
struct AppState {
    cfg: Config,
    chain: Arc<RwLock<Itzli>>,
}

#[derive(Serialize)]
struct Health { network: String, magic: String, halving: u32, port: u16, total_notes: u64 }

async fn health(State(s): State<AppState>) -> Json<Health> {
    let chain = s.chain.read().await;
    Json(Health{
        network: s.cfg.network.name.clone(),
        magic: s.cfg.network.network_magic.clone(),
        halving: s.cfg.network.halving_interval,
        port: s.cfg.network.port,
        total_notes: chain.total_notes(),
    })
}

async fn metrics(State(s): State<AppState>) -> Json<serde_json::Value> {
    let chain = s.chain.read().await;
    let reg = Config::regtest();
    let test = Config::testnet();
    Json(serde_json::json!({
        "network": s.cfg.network.name,
        "magic": s.cfg.network.network_magic,
        "halving": s.cfg.network.halving_interval,
        "port": s.cfg.network.port,
        "total_notes": chain.total_notes(),
        "caps": {"max_global": s.cfg.chain.max_global_notes, "per_tag": s.cfg.chain.max_per_tag, "batch": s.cfg.chain.max_batch_tags},
        "both_caps_match": reg.chain.max_global_notes == test.chain.max_global_notes,
    }))
}

async fn get_query(State(s): State<AppState>, Query(q): Query<HashMap<String,String>>) -> (StatusCode, Json<serde_json::Value>) {
    let tag_hex = q.get("tag").cloned().unwrap_or_default();
    let tag = match hex_to_tag(&tag_hex) {
        Some(t) => t,
        None => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"tag must be 64 hex chars"}))),
    };
    let chain = s.chain.read().await;
    let logs = chain.get_logs_by_tag(tag);
    let jlogs: Vec<serde_json::Value> = logs.iter().map(|l| serde_json::json!({
        "tag": hex::encode(&l.tag),
        "enc_note_hex": hex::encode(&l.enc_note),
        "nonce_hex": hex::encode(&l.nonce),
        "commitment_hex": hex::encode(&l.commitment),
        "version": l.version,
    })).collect();
    (StatusCode::OK, Json(serde_json::json!({"tag":tag_hex, "count": jlogs.len(), "logs": jlogs})))
}

fn hex_to_tag(s: &str) -> Option<[u8;32]> {
    let s = s.trim_start_matches("0x");
    if s.len() != 64 { return None; }
    let mut out = [0u8;32];
    for i in 0..32 {
        let b = u8::from_str_radix(&s[i*2..i*2+2], 16).ok()?;
        out[i]=b;
    }
    Some(out)
}

#[derive(Deserialize)]
struct EmitReq { tag: String, enc_note_hex: String, nonce_hex: String, commitment_hex: String, sender_hex: Option<String> }

async fn emit(State(s): State<AppState>, Json(req): Json<EmitReq>) -> (StatusCode, Json<serde_json::Value>) {
    let tag = match hex_to_tag(&req.tag) { Some(t)=>t, None=> return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"bad tag"}))) };
    let enc = match hex::decode(req.enc_note_hex.trim_start_matches("0x")) { Ok(v)=>v, Err(_)=> return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"bad enc"}))) };
    let nonce: [u8;12] = match hex::decode(req.nonce_hex.trim_start_matches("0x")) { Ok(v) if v.len()==12 => { let mut a=[0u8;12]; a.copy_from_slice(&v); a }, _=> return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"bad nonce 12 bytes"}))) };
    let commitment: [u8;32] = match hex::decode(req.commitment_hex.trim_start_matches("0x")) { Ok(v) if v.len()==32 => { let mut a=[0u8;32]; a.copy_from_slice(&v); a }, _=> return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"bad commitment 32 bytes"}))) };
    let sender: [u8;32] = match &req.sender_hex {
        Some(h) => match hex::decode(h.trim_start_matches("0x")) { Ok(v) if v.len()==32 => { let mut a=[0u8;32]; a.copy_from_slice(&v); a }, _=> [0u8;32]},
        None => [0u8;32],
    };
    let log = NoteLog{ tag, enc_note: enc.clone(), nonce, commitment, ephemeral_pk: None, version: 1 };
    let deposit = itzli_ink::MIN_DEPOSIT + (enc.len() as u128 * itzli_ink::BYTE_FEE);
    let mut chain = s.chain.write().await;
    // use distinct sender to avoid rate limit in bench; still enforces caps
    match chain.emit_tagging_log_with_deposit(log, deposit, sender) {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({"ok":true, "total": chain.total_notes()}))),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": format!("{:?}", e)}))),
    }
}

// tiny hex helper without extra dep
mod hex {
    pub fn decode(s: &str) -> Result<Vec<u8>, String> {
        if !s.len().is_multiple_of(2) { return Err("odd".into()); }
        let mut out=Vec::with_capacity(s.len()/2);
        for i in (0..s.len()).step_by(2) {
            let b=u8::from_str_radix(&s[i..i+2],16).map_err(|e| e.to_string())?;
            out.push(b);
        }
        Ok(out)
    }
    pub fn encode(bytes: &[u8]) -> String {
        let mut s=String::with_capacity(bytes.len()*2);
        for b in bytes { s.push_str(&format!("{:02x}", b)); }
        s
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).init();
    let args = Args::parse();
    let cfg = Config::from_file(&args.config);
    let port = cfg.network.port;
    let state = AppState{ cfg: cfg.clone(), chain: Arc::new(RwLock::new(Itzli::new())) };
    let app = Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .route("/query", get(get_query))
        .route("/emit", post(emit))
        .with_state(state)
        .layer(CorsLayer::permissive());
    let addr = std::net::SocketAddr::from(([127,0,0,1], port));
    println!("ITZLI node — {} (magic={}, halving={}, port={}) — --config {}", cfg.network.name, cfg.network.network_magic, cfg.network.halving_interval, port, args.config);
    println!("  health  http://127.0.0.1:{}/health  metrics http://127.0.0.1:{}/metrics", port, port);
    println!("  query   GET http://127.0.0.1:{}/query?tag=0x...64hex", port);
    println!("  emit    POST http://127.0.0.1:{}/emit  {{tag,enc_note_hex,nonce_hex,commitment_hex}}", port);
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
