use laravel::http::IntoResponse;
use laravel::prelude::*;

use laravel::axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};

use snow_scanner_worker::modules::WorkerMessages;
use snow_scanner_worker::scanners::ScannerNode;

use crate::models::ScannerRow;
use crate::services::worker_bus::WorkerBus;

/// `GET /ws` — the worker fleet's socket.
///
/// The worker binary speaks its own small JSON protocol, not the framework's
/// broadcasting protocol, so this is a plain Axum websocket inside a Laravel
/// route. That keeps the worker unchanged, which was the point of reusing the
/// crate.
pub async fn upgrade(upgrade: WebSocketUpgrade, bus: Inject<WorkerBus>) -> impl IntoResponse {
    upgrade.on_upgrade(move |socket| handle(socket, bus))
}

async fn handle(mut socket: WebSocket, bus: Inject<WorkerBus>) {
    let mut outgoing = bus.subscribe();
    let mut authenticated = false;

    loop {
        tokio::select! {
            incoming = socket.recv() => {
                let message = match incoming {
                    Some(Ok(Message::Text(text))) => text,
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => continue,
                    Some(Err(err)) => {
                        log::error!("worker socket read failed: {err}");
                        break;
                    }
                };

                let Ok(payload) = serde_json::from_str::<WorkerMessages>(&message) else {
                    log::error!("worker sent something that is not a message");
                    break;
                };

                match payload {
                    WorkerMessages::AuthenticateRequest { login } => {
                        // Same as the Rocket server: the login is recorded and
                        // the fleet is trusted, there is no credential check.
                        log::info!("worker connected: {login:?}");
                        authenticated = true;
                    }

                    WorkerMessages::GetWorkRequest {} => {
                        if !authenticated {
                            log::warn!("a worker asked for work before authenticating");
                            continue;
                        }

                        send_work(&mut socket).await;
                    }

                    WorkerMessages::ScannerFoundResponse { name, address } => {
                        record_found(&name, address).await;
                    }

                    // A worker only ever receives work; it has no reason to
                    // hand it out.
                    WorkerMessages::DoWorkRequest { .. } => {
                        log::warn!("a worker tried to hand out work");
                        break;
                    }

                    WorkerMessages::Invalid { err } => {
                        log::warn!("a worker sent an unparseable message: {err}");
                        break;
                    }
                }
            }

            queued = outgoing.recv() => {
                match queued {
                    Ok(payload) => {
                        if socket.send(Message::Text(payload.into())).await.is_err() {
                            break;
                        }
                    }
                    // A worker that fell behind misses work, and picks the rest
                    // up on its next GetWorkRequest.
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        log::warn!("worker missed {skipped} messages");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

/// Pending tasks, offered to a worker that connects mid-scan.
async fn send_work(socket: &mut WebSocket) {
    let pending = match crate::models::ScanTaskRow::pending().await {
        Ok(rows) => rows,
        Err(err) => {
            log::error!("could not read pending tasks: {err}");
            return;
        }
    };

    let networks = pending
        .iter()
        .filter_map(|row| row.cidr.parse().ok())
        .map(snow_scanner_worker::modules::Network)
        .collect();

    let payload = WorkerMessages::DoWorkRequest { networks };
    if let Ok(encoded) = serde_json::to_string(&payload) {
        let _ = socket.send(Message::Text(encoded.into())).await;
    }
}

/// The `ScannerFoundResponse` half of the old `event_bus.rs`.
async fn record_found(name: &str, address: std::net::IpAddr) {
    let Ok(scanner): Result<ScannerNode, String> = name.try_into() else {
        log::error!("a worker reported a scanner we do not know");

        return;
    };

    match ScannerRow::report(address, scanner.info.value, None).await {
        Ok(Ok(row)) => log::info!("recorded {} at {}", row.scanner_name, row.ip),
        Ok(Err(refusal)) => log::warn!("{refusal}"),
        Err(err) => log::error!("could not record a found scanner: {err}"),
    }
}
