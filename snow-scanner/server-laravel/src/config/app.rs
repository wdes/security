use laravel::config::Section;

#[derive(Clone, Section)]
pub struct AppConfig {
    /// Where `/scanners/...` and `/collections/...` read from. The Rocket
    /// server took this from the same environment variable.
    #[env("STATIC_DATA_DIR", default = "data")]
    pub static_data_dir: String,

    /// Messages buffered for a worker before it starts lagging. A worker that
    /// falls this far behind skips messages rather than stalling a scan.
    #[env("WORKER_CHANNEL_CAPACITY", default = 1024)]
    pub worker_channel_capacity: usize,
}
