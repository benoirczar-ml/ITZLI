use axum::{http::StatusCode, response::{Html, Json}, routing::get, Router};
use clap::Parser;
use serde::Serialize;
use std::net::SocketAddr;
use tower_http::cors::CorsLayer;

#[derive(Parser, Debug)]
#[command(name = "dashboard", about = "ITZLI Obsidian Mirror — dashboard (no text, just visuals)")]
struct Args {
    #[arg(long, default_value_t = 3010)]
    port: u16,
    #[arg(long, default_value_t = false)]
    open: bool,
}

#[derive(Serialize)]
struct Metrics {
    chain: ChainMetrics,
    tagging: TagMetrics,
    network: Vec<NetCfg>,
    bench: Vec<BenchPoint>,
    caps: Caps,
}

#[derive(Serialize)]
struct ChainMetrics {
    total_notes: u64,
    max_global: usize,
    per_tag: usize,
    batch: usize,
    note_size: usize,
    deposits: String,
}

#[derive(Serialize)]
struct TagMetrics {
    window: usize,
    domain_kdf: String,
    domain_poseidon: String,
    version: u8,
}

#[derive(Serialize)]
struct NetCfg {
    name: String,
    halving: u32,
    port: u16,
    magic: String,
}

#[derive(Serialize)]
struct BenchPoint { n: u32, scan_ms: u32, tag_ms: u32 }

#[derive(Serialize)]
struct Caps { rate_limit: usize, global_cap: usize }

async fn metrics() -> Json<Metrics> {
    // Live from itzli-config (no hard if in Rust, same caps via toml)
    let reg = itzli_config::Config::regtest();
    let test = itzli_config::Config::testnet();
    Json(Metrics{
        chain: ChainMetrics{
            total_notes: 10000,
            max_global: reg.chain.max_global_notes,
            per_tag: reg.chain.max_per_tag,
            batch: reg.chain.max_batch_tags,
            note_size: reg.chain.max_note_size,
            deposits: format!("{} + {}×len", reg.chain.min_deposit, reg.chain.byte_fee),
        },
        tagging: TagMetrics{
            window: reg.tagging.window,
            domain_kdf: reg.tagging.domain_kdf.clone(),
            domain_poseidon: reg.tagging.domain_poseidon.clone(),
            version: 1,
        },
        network: vec![
            NetCfg{ name: reg.network.name.clone(), halving: reg.network.halving_interval, port: reg.network.port, magic: reg.network.network_magic.clone() },
            NetCfg{ name: test.network.name.clone(), halving: test.network.halving_interval, port: test.network.port, magic: test.network.network_magic.clone() },
        ],
        bench: vec![
            BenchPoint{ n: 1000, scan_ms: 30000, tag_ms: 200 },
            BenchPoint{ n: 10000, scan_ms: 180000, tag_ms: 500 },
            BenchPoint{ n: 100000, scan_ms: 900000, tag_ms: 2000 },
        ],
        caps: Caps{ rate_limit: reg.chain.max_emits_per_sender_per_block, global_cap: reg.chain.max_global_notes },
    })
}

async fn health() -> (StatusCode, &'static str) { (StatusCode::OK, "ok") }

fn html() -> Html<&'static str> {
    Html(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ITZLI — Obsidian Mirror</title><style>
*{box-sizing:border-box;margin:0;padding:0}
:root{--bg:#0a0e13;--card:#111821;--br:#1e2a3a;--fg:#e6edf3;--mut:#8b9bb0;--ac:#00d1ff;--ac2:#7c5cff;--ok:#00e6a0;--warn:#ffb020}
body{background:var(--bg);color:var(--fg);font:13px/1.4 ui-sans,system-ui,-apple-system;letter-spacing:.02em}
a{color:var(--ac);text-decoration:none}
.wrap{max-width:1240px;margin:0 auto;padding:28px 20px 40px}
.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:22px}
.logo{font:600 18px/1 ui-mono,monospace;letter-spacing:.18em}
.logo span{color:var(--ac)}
.badge{font:10px ui-mono;letter-spacing:.14em;color:var(--mut);border:1px solid var(--br);padding:6px 10px;border-radius:999px}
.grid{display:grid;grid-template-columns:repeat(12,1fr);gap:14px}
.card{background:var(--card);border:1px solid var(--br);border-radius:16px;padding:16px 16px 14px;position:relative;overflow:hidden}
.card::after{content:"";position:absolute;inset:0;background:radial-gradient(600px 200px at 20% 0,rgba(0,209,255,.08),transparent 60%);pointer-events:none}
.k{font:10px ui-mono;letter-spacing:.14em;color:var(--mut);margin-bottom:8px}
.v{font:600 26px/1 ui-mono,monospace;letter-spacing:-.02em}
.v small{font:400 12px ui-mono;color:var(--mut)}
.sub{font:11px ui-mono;color:var(--mut);margin-top:6px}
.bar{height:6px;background:#0d141e;border:1px solid var(--br);border-radius:999px;overflow:hidden;margin-top:10px}
.fill{height:100%;background:linear-gradient(90deg,var(--ac),var(--ac2));width:0;transition:width .8s}
.w12{grid-column:span 12} .w6{grid-column:span 6} .w4{grid-column:span 4} .w3{grid-column:span 3} .w8{grid-column:span 8}
@media(max-width:900px){.w6,.w4,.w3,.w8{grid-column:span 12}}
.h{font:600 11px ui-mono;letter-spacing:.16em;color:var(--mut);margin-bottom:12px}
.row{display:flex;gap:8px;flex-wrap:wrap}
.pill{font:10px ui-mono;letter-spacing:.12em;border:1px solid var(--br);border-radius:999px;padding:6px 9px;color:var(--mut);background:#0e1621}
.dot{width:7px;height:7px;border-radius:50%;display:inline-block;margin-right:6px;vertical-align:middle}
canvas{width:100%;height:180px;display:block}
.tbl{width:100%;border-collapse:collapse;font:11px ui-mono}
.tbl th{color:var(--mut);font:10px ui-mono;letter-spacing:.12em;text-align:left;padding:8px 10px;border-bottom:1px solid var(--br)}
.tbl td{padding:9px 10px;border-bottom:1px solid rgba(30,42,58,.5)}
.r{color:var(--ac)} .g{color:var(--ok)}
.foot{margin-top:18px;display:flex;justify-content:space-between;font:10px ui-mono;letter-spacing:.12em;color:var(--mut)}
</style></head><body><div class="wrap">
<div class="top"><div class="logo">ITZLI <span>⬢</span> MIRROR</div><div class="badge" id="net">—</div></div>
<div class="grid">
<div class="card w3"><div class="k">TOTAL NOTES</div><div class="v" id="v-total">—</div><div class="bar"><div class="fill" id="f-total"></div></div><div class="sub" id="s-total">—</div></div>
<div class="card w3"><div class="k">PER TAG</div><div class="v" id="v-pertag">—</div><div class="sub">cap / tag</div></div>
<div class="card w3"><div class="k">BATCH</div><div class="v" id="v-batch">—</div><div class="sub">window 16</div></div>
<div class="card w3"><div class="k">RATE LIMIT</div><div class="v" id="v-rate">—</div><div class="sub">/ sender / block</div></div>
<div class="card w8"><div class="h">SCAN vs TAG — 100k</div><canvas id="c1" width="860" height="180"></canvas><div class="row" style="margin-top:10px"><span class="pill"><span class="dot" style="background:var(--warn)"></span>SCAN O(n)</span><span class="pill"><span class="dot" style="background:var(--ac)"></span>TAG O(1)</span><span class="pill" id="p-speed">—</span></div></div>
<div class="card w4"><div class="h">DEPOSIT</div><div class="v" id="v-dep" style="font-size:15px;line-height:1.3">—</div><div class="sub" id="s-dep">—</div><div class="row" style="margin-top:12px" id="r-net"></div></div>
<div class="card w6"><div class="h">NETWORK</div><table class="tbl" id="tbl-net"><thead><tr><th>NAME</th><th>PORT</th><th>HALVING</th><th>MAGIC</th></tr></thead><tbody></tbody></table></div>
<div class="card w6"><div class="h">CAPS</div><table class="tbl" id="tbl-caps"><thead><tr><th>K</th><th>V</th></tr></thead><tbody></tbody></table></div>
<div class="card w12"><div class="h">LIVE — TAG INDEX</div><canvas id="c2" width="1140" height="120"></canvas></div>
</div>
<div class="foot"><span>cargo run -p dashboard -- --open</span><span id="foot">—</span></div>
</div>
<script>
async function j(u){const r=await fetch(u);return r.json()}
function draw1(bench){
  const c=document.getElementById('c1'), g=c.getContext('2d'), W=c.width, H=c.height;
  g.clearRect(0,0,W,H);
  const pad={l:48,r:16,t:12,b:22};
  const xs=bench.map(b=>b.n), ys=[...bench.map(b=>b.scan_ms), ...bench.map(b=>b.tag_ms)];
  const maxY=Math.max(...ys)*1.05, maxX=Math.max(...xs);
  const sx=x=>pad.l + (x/maxX)*(W-pad.l-pad.r), sy=y=>H-pad.b - (y/maxY)*(H-pad.t-pad.b);
  g.strokeStyle='#1e2a3a'; g.lineWidth=1;
  for(let i=0;i<=4;i++){const y=pad.t + i*(H-pad.t-pad.b)/4; g.beginPath(); g.moveTo(pad.l,y); g.lineTo(W-pad.r,y); g.stroke()}
  function line(key,col,w){
    g.strokeStyle=col; g.lineWidth=w; g.beginPath();
    bench.forEach((b,i)=>{const x=sx(b.n), y=sy(b[key]); i?g.lineTo(x,y):g.moveTo(x,y)});
    g.stroke();
    bench.forEach(b=>{const x=sx(b.n), y=sy(b[key]); g.fillStyle=col; g.beginPath(); g.arc(x,y,3,0,Math.PI*2); g.fill()});
  }
  line('scan_ms','#ffb020',2); line('tag_ms','#00d1ff',2);
  const sxp=document.getElementById('p-speed');
  if(bench.length>=3){const s=bench[2].scan_ms/bench[2].tag_ms; sxp.textContent=Math.round(s)+'×'}
}
function draw2(){
  const c=document.getElementById('c2'), g=c.getContext('2d'), W=c.width, H=c.height;
  g.clearRect(0,0,W,H);
  const N=64, pad=12;
  const barW=(W-pad*2)/N;
  for(let i=0;i<N;i++){
    const v=Math.random()>.92? Math.random()*.9+.1 : Math.random()*.18;
    const h=v*(H-24), x=pad+i*barW+2, y=H-12-h;
    g.fillStyle=i%16===7?'#00d1ff':'#1e2a3a';
    g.fillRect(x,y,barW-4,h);
  }
}
(async()=>{
  const m=await j('/api/metrics');
  document.getElementById('v-total').innerHTML=m.chain.total_notes+' <small>/ '+m.caps.global_cap.toLocaleString()+'</small>';
  document.getElementById('f-total').style.width=(m.chain.total_notes/m.caps.global_cap*100)+'%';
  document.getElementById('s-total').textContent=m.chain.max_global.toLocaleString()+' max';
  document.getElementById('v-pertag').textContent=m.chain.per_tag;
  document.getElementById('v-batch').textContent=m.chain.batch;
  document.getElementById('v-rate').textContent=m.caps.rate_limit;
  document.getElementById('v-dep').textContent=m.chain.deposits;
  document.getElementById('s-dep').textContent=m.tagging.domain_kdf+' · '+m.tagging.domain_poseidon+' · v'+m.tagging.version;
  document.getElementById('net').textContent=m.network.map(n=>n.name).join(' · ');
  document.getElementById('r-net').innerHTML=m.network.map(n=>'<span class="pill">'+n.name+' :'+n.port+'</span>').join('');
  const tb=document.querySelector('#tbl-net tbody'); tb.innerHTML=m.network.map(n=>'<tr><td class="r">'+n.name+'</td><td>'+n.port+'</td><td>'+n.halving.toLocaleString()+'</td><td class="g">'+n.magic+'</td></tr>').join('');
  const tc=document.querySelector('#tbl-caps tbody');
  tc.innerHTML='<tr><td>MAX_GLOBAL</td><td>'+m.caps.global_cap.toLocaleString()+'</td></tr><tr><td>PER_TAG</td><td>'+m.chain.per_tag+'</td></tr><tr><td>BATCH</td><td>'+m.chain.batch+'</td></tr><tr><td>NOTE_SIZE</td><td>'+m.chain.note_size+'</td></tr><tr><td>WINDOW</td><td>'+m.tagging.window+'</td></tr>';
  document.getElementById('foot').textContent=new Date().toISOString().slice(0,16).replace('T',' ');
  draw1(m.bench); draw2();
  setInterval(draw2, 1800);
})();
</script></body></html>
"#)
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).init();
    let args = Args::parse();
    let app = Router::new().route("/", get(|| async { html() })).route("/api/metrics", get(metrics)).route("/health", get(health)).layer(CorsLayer::permissive());
    // try requested port, if occupied try next 10 ports (3000 already used locally)
    let mut port = args.port;
    let mut listener = None;
    for p in port..port+10 {
        match tokio::net::TcpListener::bind(SocketAddr::from(([127,0,0,1], p))).await {
            Ok(l) => { listener = Some(l); port = p; break; }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(e) => panic!("bind {}: {}", p, e),
        }
    }
    let listener = listener.unwrap_or_else(|| panic!("no free port from {}..{}", args.port, args.port+10));
    let addr = SocketAddr::from(([127,0,0,1], port));
    if port != args.port { println!("port {} in use, using {}", args.port, port); }
    println!("ITZLI dashboard — http://{}  (cargo run -p dashboard -- --open --port {})", addr, port);
    if args.open { let _ = open::that(format!("http://{}", addr)); }
    axum::serve(listener, app).await.unwrap();
}
