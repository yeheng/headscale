//! Throwaway spike: prove a real `tailscaled` can complete the Tailscale
//! control protocol against a Rust server.
//!
//! See `README.md` in this directory for how to run it.

mod log;
mod mapper;
mod noise;
mod outer;
mod state;
mod tailcfg;
mod tunnel;
mod zstdframe;

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use ts_keys::X25519KeyPair;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::state::{Config, State};

struct Args {
    listen: SocketAddr,
    auth_key: String,
    base_domain: String,
    domain: String,
    derp_host: String,
    derp_port: u16,
    keepalive_secs: u64,
    log_file: Option<String>,
    noise_key: Option<String>,
}

fn usage() -> ! {
    eprintln!(
        "usage: spike [options]

  --listen <ip:port>      address to serve plain HTTP on (default 127.0.0.1:8080)
  --auth-key <key>        pre-auth key the client must present (default spike-auth-key)
  --base-domain <domain>  dns.base_domain (default tailnet.internal)
  --domain <host>         MapResponse.Domain (default: the --listen host)
  --derp-host <host>      advertised DERP node host (default 127.0.0.1)
  --derp-port <port>      advertised DERP node port (default: the --listen port)
  --keepalive-secs <n>    map long-poll keep-alive interval (default 25)
  --noise-key <hex>       reuse a control key: 64 hex digits, no prefix
  --log-file <path>       also append the log to this file
"
    );
    std::process::exit(2);
}

fn parse_args() -> Args {
    let mut a = Args {
        listen: "127.0.0.1:8080".parse().unwrap(),
        auth_key: "spike-auth-key".to_string(),
        base_domain: "tailnet.internal".to_string(),
        domain: String::new(),
        derp_host: "127.0.0.1".to_string(),
        derp_port: 0,
        keepalive_secs: 25,
        log_file: None,
        noise_key: None,
    };
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < argv.len() {
        let flag = argv[i].as_str();
        let mut val = || {
            i += 1;
            argv.get(i).cloned().unwrap_or_else(|| {
                eprintln!("missing value for {flag}");
                usage()
            })
        };
        match flag {
            "--listen" => a.listen = val().parse().expect("--listen must be ip:port"),
            "--auth-key" => a.auth_key = val(),
            "--base-domain" => a.base_domain = val(),
            "--domain" => a.domain = val(),
            "--derp-host" => a.derp_host = val(),
            "--derp-port" => a.derp_port = val().parse().expect("--derp-port must be a number"),
            "--keepalive-secs" => {
                a.keepalive_secs = val().parse().expect("--keepalive-secs must be a number")
            }
            "--noise-key" => a.noise_key = Some(val()),
            "--log-file" => a.log_file = Some(val()),
            "-h" | "--help" => usage(),
            other => {
                eprintln!("unknown flag {other}");
                usage()
            }
        }
        i += 1;
    }
    if a.domain.is_empty() {
        a.domain = a.listen.ip().to_string();
    }
    if a.derp_port == 0 {
        a.derp_port = a.listen.port();
    }
    a
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args();
    log::init(args.log_file.as_deref());

    // The control (Noise) key. headscale persists it in noise_private.key;
    // the spike generates one per run unless --noise-key is given.
    let control = match &args.noise_key {
        Some(hex) => {
            let hex = hex.trim();
            if hex.len() != 64 {
                return Err("--noise-key must be 64 hex digits".into());
            }
            let mut raw = [0u8; 32];
            for (i, c) in hex.as_bytes().chunks(2).enumerate() {
                raw[i] = u8::from_str_radix(std::str::from_utf8(c)?, 16)?;
            }
            // Go clamps the stored private bytes at creation
            // (types/key/util.go:49-51); x25519-dalek clamps inside
            // `PublicKey::from` and `diffie_hellman`, so both derive the same
            // public key from the same bytes.
            let private = StaticSecret::from(raw);
            let public = PublicKey::from(&private);
            X25519KeyPair { public, private }
        }
        None => X25519KeyPair::random(),
    };
    outer::set_control_public_key(&control);

    let cfg = Config {
        auth_key: args.auth_key.clone(),
        base_domain: args.base_domain.clone(),
        domain: args.domain.clone(),
        derp_host: args.derp_host.clone(),
        derp_port: args.derp_port,
        keepalive_secs: args.keepalive_secs,
        user_id: 1,
        user_login: "spike@example.com".to_string(),
        user_display: "spike".to_string(),
    };
    let st = Arc::new(State::new(cfg));
    let control = Arc::new(control);

    let listener = TcpListener::bind(args.listen).await?;
    log!(
        "spike listening on http://{} (auth key {:?}, base domain {}, derp {}:{})",
        args.listen,
        args.auth_key,
        args.base_domain,
        args.derp_host,
        args.derp_port
    );
    log!(
        "control (noise) public key: {}",
        tailcfg::key_string(tailcfg::MKEY, &control.public.to_bytes())
    );
    log!(
        "capability-version floor {} (headscale pins tailcfg.CurrentCapabilityVersion = {}); \
         the negotiated version is whatever the client puts in its initiation header",
        tailcfg::MIN_SUPPORTED_CAPABILITY_VERSION,
        tailcfg::CURRENT_CAPABILITY_VERSION
    );

    tokio::select! {
        _ = outer::serve(listener, Arc::clone(&st), Arc::clone(&control)) => {}
        _ = tokio::signal::ctrl_c() => { log!("shutting down"); }
    }
    Ok(())
}
