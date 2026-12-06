#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod app;
pub mod config;
pub mod http;
pub mod models;
pub mod routes;
pub mod services;

pub use app::configure;

pub mod testing;
