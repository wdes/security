use laravel::Result;
use laravel::db::{self, values};
use laravel::time::Timestamp;

/// A row of `scanners`.
///
/// A `db::FromRow` struct rather than a model on purpose: the table's primary
/// key is `(ip, ip_type)`, and a Laravel model expects one key column named
/// `id`. A surrogate key would be a schema change the worker binary and the
/// existing rows do not need, so these queries go through the query builder.
///
/// `ip_type` is the address family, 4 or 6 — the worker's `Scanner::find_or_new`
/// has always written it that way.
#[derive(Debug, Clone, db::FromRow)]
pub struct ScannerRow {
    pub ip: String,
    pub ip_type: u8,
    pub scanner_name: String,
    pub ip_ptr: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Option<Timestamp>,
    pub last_seen_at: Option<Timestamp>,
    pub last_checked_at: Option<Timestamp>,
}

impl ScannerRow {
    /// # Errors
    ///
    /// When the query fails.
    pub async fn find(ip: &str, ip_type: u8) -> Result<Option<Self>> {
        db::table("scanners")
            .filter(db::col("ip").eq(ip) & db::col("ip_type").eq(ip_type))
            .first()
            .await
    }

    /// One address per row that matched `scanner_name`, for `/scanners/<name>`.
    ///
    /// # Errors
    ///
    /// When the query fails.
    pub async fn ips_for(scanner_name: &str) -> Result<Vec<String>> {
        let rows: Vec<Self> = db::table("scanners")
            .filter(db::col("scanner_name").eq(scanner_name))
            .order_by(db::col("created_at").desc())
            .get()
            .await?;

        Ok(rows.into_iter().map(|row| row.ip).collect())
    }

    /// What the Rocket server's `Scanner::find_or_new` did: insert on first
    /// sight, and on later sightings only move the timestamps.
    ///
    /// `Err(String)` is the refusal, so a caller can tell "the database said no"
    /// from "this row already belongs to a different scanner".
    ///
    /// # Errors
    ///
    /// When the lookup or the write fails.
    pub async fn report(
        address: std::net::IpAddr,
        scanner_name: &str,
        ptr: Option<String>,
    ) -> Result<std::result::Result<Self, String>> {
        let ip = address.to_string();
        let ip_type = if address.is_ipv6() { 6 } else { 4 };
        let now = Timestamp::now();

        let row = match Self::find(&ip, ip_type).await? {
            Some(mut row) => {
                row.last_seen_at = Some(now);
                row.last_checked_at = Some(now);
                row.updated_at = Some(now);
                row.ip_ptr = ptr.or(row.ip_ptr);

                row
            }
            None => Self {
                ip: ip.clone(),
                ip_type,
                scanner_name: scanner_name.to_string(),
                ip_ptr: ptr,
                created_at: now,
                updated_at: None,
                last_seen_at: None,
                last_checked_at: None,
            },
        };

        if row.scanner_name != scanner_name {
            return Ok(Err(format!(
                "{ip} is already recorded as a {} scanner",
                row.scanner_name
            )));
        }

        db::table("scanners")
            .upsert(
                values! {
                    "ip": row.ip.as_str(),
                    "ip_type": row.ip_type,
                    "scanner_name": row.scanner_name.as_str(),
                    "ip_ptr": row.ip_ptr.as_deref(),
                    "created_at": row.created_at,
                    "updated_at": row.updated_at,
                    "last_seen_at": row.last_seen_at,
                    "last_checked_at": row.last_checked_at,
                },
                ["ip", "ip_type"],
                ["ip_ptr", "updated_at", "last_seen_at", "last_checked_at"],
            )
            .await?;

        Ok(Ok(row))
    }
}

/// A row of `scan_tasks`. Same reason as `ScannerRow` for the query builder:
/// the primary key is `(task_group_id, cidr)`.
#[derive(Debug, Clone, db::FromRow)]
pub struct ScanTaskRow {
    pub task_group_id: String,
    pub cidr: String,
    pub created_by_username: String,
    pub created_at: Timestamp,
    pub updated_at: Option<Timestamp>,
    pub started_at: Option<Timestamp>,
    pub still_processing_at: Option<Timestamp>,
    pub ended_at: Option<Timestamp>,
}

impl ScanTaskRow {
    /// Every task, newest first, for `/scan/tasks`.
    ///
    /// # Errors
    ///
    /// When the query fails.
    pub async fn list() -> Result<Vec<Self>> {
        db::table("scan_tasks")
            .order_by(db::col("created_at").desc())
            .get()
            .await
    }

    /// Tasks no worker has reported a start on yet: what a worker that connects
    /// mid-scan is handed.
    ///
    /// # Errors
    ///
    /// When the query fails.
    pub async fn pending() -> Result<Vec<Self>> {
        db::table("scan_tasks")
            .filter(db::col("started_at").is_null())
            .order_by(db::col("created_at").asc())
            .get()
            .await
    }

    /// One row per requested range, all sharing a task group id.
    ///
    /// # Errors
    ///
    /// When a row cannot be written.
    pub async fn create_group(task_group_id: &str, ranges: &[String], username: &str) -> Result<Vec<Self>> {
        let now = Timestamp::now();

        let rows: Vec<Self> = ranges
            .iter()
            .map(|range| Self {
                task_group_id: task_group_id.to_string(),
                cidr: range.clone(),
                created_by_username: username.to_string(),
                created_at: now,
                updated_at: None,
                started_at: None,
                still_processing_at: None,
                ended_at: None,
            })
            .collect();

        for row in &rows {
            db::table("scan_tasks")
                .insert(values! {
                    "task_group_id": row.task_group_id.as_str(),
                    "cidr": row.cidr.as_str(),
                    "created_by_username": row.created_by_username.as_str(),
                    "created_at": row.created_at,
                })
                .await?;
        }

        Ok(rows)
    }
}
