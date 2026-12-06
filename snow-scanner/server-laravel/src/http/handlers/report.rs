use std::net::IpAddr;

use laravel::prelude::*;
use laravel::view::Html;

use snow_scanner_worker::detection::validate_ip;
use snow_scanner_worker::scanners::ScannerData;

use crate::models::ScannerRow;
use crate::services::reverse_dns;

#[laravel::input]
pub struct ReportInput {
    pub ip: String,
}

/// `POST /report`
///
/// The four answers the Rocket handler gave, in the same order of precedence:
/// the "Reported a …" sentence, the 422 "did not match" sentence, a 500 when
/// the row could not be saved, and a 500 when the lookup failed.
///
/// # Errors
///
/// When the form cannot be parsed or the row cannot be written.
pub async fn store(request: Request) -> laravel::Result<Response> {
    let input: ReportInput = request.parse()?;

    let Ok(address) = input.ip.trim().parse::<IpAddr>() else {
        return Ok(html(StatusCode::UNPROCESSABLE_ENTITY, "Invalid IP address"));
    };

    let found = match reverse_dns::lookup(address).await {
        Ok(found) => found,
        Err(err) => {
            log::error!("{err}");

            return Ok(html(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("The IP <b>{address}</a> did encounter en error at resolve time."),
            ));
        }
    };

    let Some(scanner) = found.scanner else {
        return Ok(html(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!(
                "The IP <b>{address}</a> resolved as {:?} did not match known scanners patterns.",
                found.ptr
            ),
        ));
    };

    // The Rocket server checked this after the lookup, and answered 500.
    if !validate_ip(address) {
        log::error!("Invalid IP address: {address}");

        return Ok(html(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("The IP <b>{address}</a> did encounter en error at resolve time."),
        ));
    }

    let data: ScannerData = scanner.info;

    match ScannerRow::report(address, data.value, found.ptr.clone()).await? {
        Ok(row) => Ok(Html::raw(sentence_for(&row, data.funny_name)).into_response()),
        Err(refusal) => {
            log::error!("{refusal}");

            Ok(html(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!(
                    "The IP {address} resolved as {} could not be saved, server error: {refusal}.",
                    found.ptr.unwrap_or_else(|| "No value".to_string())
                ),
            ))
        }
    }
}

/// The sentence `/report` returns, worded exactly as the Rocket server worded
/// it, including the always-taken `since` branch: `Scanner::save` sets
/// `last_checked_at`, so the shorter branch was unreachable there too.
fn sentence_for(row: &ScannerRow, funny_name: &str) -> String {
    let ptr = row.ip_ptr.clone().unwrap_or_default();

    row.last_checked_at.map_or_else(
        || format!("Reported a {funny_name}! <b>{}</b> known as {ptr}.", row.ip),
        |date| {
            format!(
                "Reported a {funny_name}! <b>{}</b> known as {ptr} since {date}.",
                row.ip
            )
        },
    )
}

fn html(status: StatusCode, body: &str) -> Response {
    (status, Html::raw(body.to_string())).into_response()
}
