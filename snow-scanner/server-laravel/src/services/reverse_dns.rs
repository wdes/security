use std::net::IpAddr;

use dns_ptr_resolver::{ResolvedResult, get_ptr};
use weighted_rs::Weight;

use snow_scanner_worker::detection::{get_dns_client, get_dns_server_config};
use snow_scanner_worker::scanners::ScannerNode;
use snow_scanner_worker::utils::get_dns_rr;

/// What `/report` learns about an address.
pub struct Lookup {
    /// The PTR target, stored as `scanners.ip_ptr`. `None` when the address has
    /// no reverse record.
    pub ptr: Option<String>,
    /// The scanner the queried name matched, if any.
    pub scanner: Option<ScannerNode>,
}

/// The reverse lookup, with the same resolver setup the Rocket server used: a
/// name server picked from `get_dns_rr()`, five second timeout, one try.
///
/// The resolver is blocking, and the Rocket server ran it on a `std::thread` it
/// joined. `spawn_blocking` keeps it off the async worker thread without a
/// thread per request.
///
/// # Errors
///
/// When no name server is configured, when the resolver fails, or when the
/// blocking task itself panics.
pub async fn lookup(address: IpAddr) -> Result<Lookup, String> {
    let resolved: ResolvedResult = tokio::task::spawn_blocking(move || {
        let mut servers = get_dns_rr();

        let Some(server_ips) = servers.next() else {
            // No name server in the round robin is a deployment fault, not a bad
            // request: say so rather than panicking the way `unwrap()` would.
            return Err("No name server configured for reverse lookups".to_string());
        };

        let client = get_dns_client(&get_dns_server_config(&server_ips));

        get_ptr(address, client).map_err(|_err| "Resolving error".to_string())
    })
    .await
    .map_err(|err| format!("Reverse lookup panicked: {err}"))??;

    let scanner: Result<ScannerNode, String> = resolved.query.try_into();

    Ok(Lookup {
        ptr: resolved.result.as_ref().map(hickory_resolver::proto::rr::Name::to_utf8),
        scanner: scanner.ok(),
    })
}
