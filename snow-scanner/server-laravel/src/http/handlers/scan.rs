use std::str::FromStr;

use laravel::prelude::*;
use laravel::view::Html;
use uuid::Uuid;

use snow_scanner_worker::modules::{Network, WorkerMessages};

use crate::models::ScanTaskRow;
use crate::services::worker_bus::WorkerBus;

const SCAN_TASKS_HEAD: &str = include_str!("../../../resources/views/scan-tasks-head.html");
const SCAN_TASKS_FOOT: &str = include_str!("../../../resources/views/scan-tasks-foot.html");

#[laravel::input]
pub struct ScanInput {
    pub username: String,
    pub ips: String,
}

/// `POST /scan`
///
/// # Errors
///
/// When the form cannot be parsed or a task cannot be written.
pub async fn store(bus: Inject<WorkerBus>, request: Request) -> laravel::Result<Response> {
    let input: ScanInput = request.parse()?;

    if input.username.len() < 4 {
        return Ok(plain(StatusCode::UNPROCESSABLE_ENTITY, "Invalid username"));
    }

    let mut ranges: Vec<String> = Vec::new();

    for line in input.ips.lines() {
        let line = line.trim();

        if line.is_empty() {
            continue;
        }

        match cidr::IpCidr::from_str(line) {
            Ok(range) => ranges.push(range.to_string()),
            Err(err) => {
                return Ok(plain(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("Invalid value: {line}: {err}"),
                ));
            }
        }
    }

    if ranges.is_empty() {
        return Ok(plain(StatusCode::UNPROCESSABLE_ENTITY, "No range given"));
    }

    let task_group_id = Uuid::now_v7().to_string();
    let rows = ScanTaskRow::create_group(&task_group_id, &ranges, &input.username).await?;

    // One message per range, as before: the workers pick the ranges they are
    // allowed to touch and ignore the rest.
    for row in &rows {
        if let Ok(range) = cidr::IpCidr::from_str(&row.cidr) {
            bus.publish(&WorkerMessages::DoWorkRequest {
                networks: vec![Network(range)],
            });
        }
    }

    Ok(Html::raw(format!("New task added: {task_group_id} !")).into_response())
}

/// `GET /scan/tasks`
///
/// # Errors
///
/// When the tasks cannot be read.
pub async fn index() -> laravel::Result<Response> {
    let rows = ScanTaskRow::list().await?;

    let mut html = vec![SCAN_TASKS_HEAD.to_string()];

    for row in rows {
        html.push(format!(
            "<tr><td>{}</td><td>{:#?}</td><td>{:#?}</td><td>{:#?}</td></tr>",
            row.cidr, row.started_at, row.still_processing_at, row.ended_at
        ));
    }

    html.push(SCAN_TASKS_FOOT.to_string());

    Ok(Html::raw(html.join("\n")).into_response())
}

fn plain(status: StatusCode, body: impl Into<String>) -> Response {
    (status, body.into()).into_response()
}
