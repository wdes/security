use laravel::config::Section;
use laravel::http::IntoResponse;
use laravel::prelude::*;

use crate::config::app::AppConfig;
use crate::services::secure_path;

/// `GET /collections/{vendor}/{collection}`
///
/// Serves a file out of `$STATIC_DATA_DIR/collections/<vendor>/<collection>`.
///
/// # Errors
///
/// When the configured path cannot be resolved or read.
pub async fn show(params: Params<(String, String)>, config: Section<AppConfig>) -> laravel::Result<impl IntoResponse> {
    let (vendor, collection) = params.0;

    let Some(path) = secure_path::resolve(&config.static_data_dir, &["collections", &vendor, &collection]) else {
        return Ok(not_found(format!("{vendor}/{collection} is not a collection")));
    };

    Ok(match std::fs::read(&path) {
        Ok(bytes) => (StatusCode::OK, bytes).into_response(),
        Err(err) => not_found(format!("{vendor}/{collection}: {err}")),
    })
}

fn not_found(body: impl Into<String>) -> Response {
    (StatusCode::NOT_FOUND, body.into()).into_response()
}
