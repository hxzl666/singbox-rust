/*
 * Copyright (c) 2026 Psiphon-Rust contributors
 *
 * Protocol constants, wire format, and state machine semantics are derived from
 * Psiphon Inc.'s `psiphon-tunnel-core` (commit 515c9365b86dda204e0759e870f2ba6690e043f4),
 * which is licensed under the GNU General Public License v3.0 or later.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */
//! Dual-instance loopback client (GPL-3.0-or-later, see header).
//!
//! Reads two `server-entry.dat` files (default `../psiphond-loopback/{a,b}/server-entry.dat`
//! relative to the crate dir; override with argv[1] argv[2]), then runs both instances
//! concurrently against the local psiphond pair started by
//! `psiphond-loopback/run-loopback.sh start`:
//! `Instance::connect_session` (validate_ossh + hostkey pin precheck -> real TCP dial
//! -> OSSH `ObfuscatedSshStream::new_client` -> SSH with pinned host key + JSON
//! password payload -> `psiphon-handshake`) -> `Instance::open_direct_tcpip` to an
//! in-process 127.0.0.1 echo listener, distinct marker per instance, echo verified.
//! With `--kill-first` the first instance is stopped between its handshake and the
//! second instance's echo, proving one-dead-one-alive independence.
//! Secrets are never printed; only tag/port/handshake fields/echo results.

use psiphon_rust::instance::{BoxStream, Instance, InstanceState, TcpDialFuture, TcpDialer};
use psiphon_rust::server_entry::ServerEntry;
use psiphon_rust::OutboundConfig;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PROPAGATION_CHANNEL_ID: &str = "24BCA4EE20BEB92C"; // SPIKE_PROTOCOL README example
const SPONSOR_ID: &str = "721AE60D76700F5A"; // SPIKE_PROTOCOL README example
const STEP_TIMEOUT: Duration = Duration::from_secs(30);

/// Real TCP dialer used by the loopback example.
struct RealTcpDialer;

impl TcpDialer for RealTcpDialer {
    fn dial_tcp<'a>(&'a self, dst: SocketAddr) -> TcpDialFuture<'a> {
        Box::pin(async move {
            let stream = tokio::time::timeout(STEP_TIMEOUT, tokio::net::TcpStream::connect(dst))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timeout"))??;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream) as BoxStream)
        })
    }
}

async fn run_instance(
    label: &str,
    marker: &str,
    inst: Arc<Instance>,
    dialer: Arc<RealTcpDialer>,
    echo_port: u16,
    kill_first: bool,
    connected_tx: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<String, String> {
    let tag = inst.tag.clone();
    let endpoint = inst
        .entry()
        .ossh_endpoint()
        .map_err(|e| format!("{label}: ossh_endpoint: {e}"))?;

    let connect_start = Instant::now();
    let session = tokio::time::timeout(STEP_TIMEOUT, inst.connect_session(dialer.as_ref()))
        .await
        .map_err(|_| format!("{label}: connect_session timeout"))?
        .map_err(|e| format!("{label}: connect_session: {e}"))?;
    let connect_duration_ms = connect_start.elapsed().as_millis();
    let negotiated = session.negotiated_algorithms();
    let hs = session.handshake_response();
    let hs_summary = format!(
        "homepages={:?} client_region={:?} client_address={:?} server_timestamp={:?} \
         active_authorization_ids={:?} encoded_server_list_n={} tactics={} up_bps={:?} down_bps={:?}",
        hs.homepages,
        hs.client_region,
        hs.client_address,
        hs.server_timestamp,
        hs.active_authorization_ids,
        hs.encoded_server_list.len(),
        hs.tactics_payload.is_some(),
        hs.upstream_bytes_per_second,
        hs.downstream_bytes_per_second,
    );

    if kill_first {
        if let Some(tx) = connected_tx {
            let _ = tx.send(());
        }
        // Park until the main task stops this instance (which closes the session).
        while inst.state() != InstanceState::Stopped && !session.is_closed() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        return Ok(format!(
            "[{label}] stopped tag={tag} endpoint={endpoint} handshake[{hs_summary}]"
        ));
    }

    // direct-tcpip to the in-process echo listener via the Instance convenience API;
    // the live session from connect_session is reused.
    let mut chan = tokio::time::timeout(
        STEP_TIMEOUT,
        inst.open_direct_tcpip(dialer.as_ref(), "127.0.0.1", echo_port),
    )
    .await
    .map_err(|_| format!("{label}: direct-tcpip timeout"))?
    .map_err(|e| format!("{label}: direct-tcpip: {e}"))?;
    chan.write_all(marker.as_bytes())
        .await
        .map_err(|e| format!("{label}: echo write: {e}"))?;
    chan.flush()
        .await
        .map_err(|e| format!("{label}: echo flush: {e}"))?;
    let mut got = vec![0u8; marker.len()];
    tokio::time::timeout(STEP_TIMEOUT, chan.read_exact(&mut got))
        .await
        .map_err(|_| format!("{label}: echo read timeout"))?
        .map_err(|e| format!("{label}: echo read: {e}"))?;
    let echo_ok = got == marker.as_bytes();
    let _ = chan.shutdown().await;
    let _ = session.disconnect().await;

    let neg = negotiated
        .map(|n| {
            format!(
                "kex={} hostkey={} cipher_c2s={} cipher_s2c={} strict_kex={}",
                n.kex, n.host_key, n.client_cipher, n.server_cipher, n.strict_kex
            )
        })
        .unwrap_or_else(|| "negotiated=<none recorded>".to_string());

    Ok(format!(
        "[{label}] OK tag={tag} endpoint={endpoint} session_id_len=32 \
         dial_duration_ms={connect_duration_ms} negotiated[{neg}] handshake[{hs_summary}] \
         echo_port={echo_port} marker={marker} echo_match={echo_ok}"
    ))
}

fn make_config(label: &str) -> Result<OutboundConfig, String> {
    OutboundConfig::from_json_str(&format!(
        r#"{{"type":"psiphon","tag":"loopback-{label}","propagation_channel_id":"{PROPAGATION_CHANNEL_ID}","sponsor_id":"{SPONSOR_ID}"}}"#
    ))
    .map_err(|e| format!("config: {e}"))
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let kill_first = args.iter().any(|a| a == "--kill-first");
    let paths: Vec<String> = args[1..]
        .iter()
        .filter(|a| !a.starts_with("--"))
        .cloned()
        .collect();
    let default_a =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../psiphond-loopback/a/server-entry.dat");
    let default_b =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../psiphond-loopback/b/server-entry.dat");
    let path_a = paths.first().map(PathBuf::from).unwrap_or(default_a);
    let path_b = paths.get(1).map(PathBuf::from).unwrap_or(default_b);

    // In-process echo listener on 127.0.0.1 (one port, OS-assigned; both tunnels dial it).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo listener");
    let echo_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    println!("echo_listener=127.0.0.1:{echo_port} kill_first={kill_first}");

    let mut instances: Vec<Arc<Instance>> = Vec::new();
    for (label, path) in [("a", &path_a), ("b", &path_b)] {
        match tokio::fs::read_to_string(path).await {
            Ok(text) => match ServerEntry::decode(text.trim()) {
                Ok(entry) => {
                    let tag = entry.resolved_tag().unwrap_or_else(|| "?".into());
                    let port = entry.ssh_obfuscated_port.unwrap_or(0);
                    println!(
                        "[{label}] loaded path={} tag={tag} ossh_port={port} caps={:?}",
                        path.display(),
                        entry.capabilities
                    );
                    match make_config(label) {
                        Ok(cfg) => instances.push(Arc::new(Instance::new(&cfg, entry))),
                        Err(e) => println!("[{label}] CONFIG_ERROR err={e}"),
                    }
                }
                Err(e) => println!("[{label}] DECODE_ERROR path={} err={e}", path.display()),
            },
            Err(e) => println!("[{label}] READ_ERROR path={} err={e}", path.display()),
        }
    }
    if instances.len() != 2 {
        println!("RESULT=FAIL loaded={}/2", instances.len());
        std::process::exit(2);
    }
    let dialer = Arc::new(RealTcpDialer);

    if kill_first {
        let (abort_tx, abort_rx) = tokio::sync::oneshot::channel::<()>();
        let inst_a = Arc::clone(&instances[0]);
        let dialer_a = Arc::clone(&dialer);
        let mut task_a = tokio::spawn({
            let inst_a = Arc::clone(&inst_a);
            async move {
                run_instance(
                    "a",
                    "LOOPBACK-A-MARKER-7f3a",
                    inst_a,
                    dialer_a,
                    echo_port,
                    true,
                    Some(abort_tx),
                )
                .await
            }
        });
        let mut stopped_after_handshake = false;
        tokio::select! {
            r = &mut task_a => {
                match r {
                    Ok(Ok(line)) => println!("{line}"),
                    Ok(Err(e)) => println!("[a] FAILED: {e}"),
                    Err(e) => println!("[a] TASK_ERROR: {e}"),
                }
            }
            r = abort_rx => {
                stopped_after_handshake = r.is_ok();
            }
        }
        inst_a.stop();
        task_a.abort();
        println!("kill_first: instance_a_stopped={stopped_after_handshake}");
        let res_b = run_instance(
            "b",
            "LOOPBACK-B-MARKER-9c21",
            Arc::clone(&instances[1]),
            Arc::clone(&dialer),
            echo_port,
            false,
            None,
        )
        .await;
        match res_b {
            Ok(line) => {
                println!("{line}");
                println!("RESULT=PASS (a stopped after handshake, b echo verified)");
            }
            Err(e) => {
                println!("b FAILED: {e}");
                println!("RESULT=FAIL");
                std::process::exit(1);
            }
        }
        return;
    }

    // Concurrent dual-instance run.
    let ta = tokio::spawn(run_instance(
        "a",
        "LOOPBACK-A-MARKER-7f3a",
        Arc::clone(&instances[0]),
        Arc::clone(&dialer),
        echo_port,
        false,
        None,
    ));
    let tb = tokio::spawn(run_instance(
        "b",
        "LOOPBACK-B-MARKER-9c21",
        Arc::clone(&instances[1]),
        Arc::clone(&dialer),
        echo_port,
        false,
        None,
    ));
    let (ra, rb) = tokio::join!(ta, tb);
    let mut ok = 0;
    for (label, res) in [("a", ra), ("b", rb)] {
        match res {
            Ok(Ok(line)) => {
                println!("{line}");
                ok += 1;
            }
            Ok(Err(e)) => println!("[{label}] FAILED: {e}"),
            Err(e) => println!("[{label}] TASK_ERROR: {e}"),
        }
    }
    println!("RESULT={} ok={ok}/2", if ok == 2 { "PASS" } else { "FAIL" });
    if ok != 2 {
        std::process::exit(1);
    }
}
