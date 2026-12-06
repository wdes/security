use laravel::axum::http::header;
use laravel::config::Section;
use laravel::prelude::*;

use snow_scanner_worker::detection::ScannerNode;
use snow_scanner_worker::scanners::ScannerMethods;

use crate::config::app::AppConfig;
use crate::models::ScannerRow;
use crate::services::secure_path;

/// `GET /scanners/<scanner>`
///
/// Two answers, as before: the file for the scanners that ship a range list,
/// and the addresses on record for the rest.
///
/// # Errors
///
/// When the addresses on record cannot be read.
pub async fn show(scanner: Params<String>, config: Section<AppConfig>) -> laravel::Result<Response> {
    let name = scanner.0;

    let Ok(scanner) = ScannerNode::try_from(name.as_str()) else {
        return Ok(not_found(format!("Unknown scanner {name}")));
    };

    if let Some(file_name) = scanner.static_file_name() {
        let Some(path) = secure_path::resolve(&config.static_data_dir, &["scanners", file_name]) else {
            return Ok(not_found(format!("Unknown scanner {name}")));
        };

        return match std::fs::read(&path) {
            Ok(bytes) => Ok(([(header::CONTENT_TYPE, "text/plain")], bytes).into_response()),
            Err(err) => Ok(not_found(format!("{}: {err}", path.display()))),
        };
    }

    let addresses = ScannerRow::ips_for(scanner.info.value).await?;

    Ok(addresses.join("\n").into_response())
}

fn not_found(body: impl Into<String>) -> Response {
    (StatusCode::NOT_FOUND, body.into()).into_response()
}
