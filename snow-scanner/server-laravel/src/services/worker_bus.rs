use tokio::sync::broadcast;

use snow_scanner_worker::modules::WorkerMessages;

/// The seam between an HTTP request that wants work done and the workers
/// holding the sockets.
///
/// The Rocket server had `event_bus.rs` for this: a thread per event, an mpsc
/// into the websocket handler. A broadcast channel does the same job without a
/// thread, because every worker wants every job — the workers filter by the
/// ranges they are allowed to touch.
pub struct WorkerBus {
    sender: broadcast::Sender<String>,
}

impl WorkerBus {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (sender, _) = broadcast::channel(capacity);

        Self { sender }
    }

    /// Queue a message for every connected worker. A worker that has not
    /// connected yet is not an error: it will pick up pending tasks on login.
    pub fn publish(&self, message: &WorkerMessages) {
        let Ok(payload) = serde_json::to_string(message) else {
            log::error!("could not encode a worker message");

            return;
        };

        // Err means nobody is subscribed, which is normal on an idle fleet.
        let _ = self.sender.send(payload);
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<String> {
        self.sender.subscribe()
    }
}
