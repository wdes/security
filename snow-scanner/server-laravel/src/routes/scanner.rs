use laravel::prelude::*;

use crate::http::handlers::{collection, index, report, scan, scanner, worker_socket};

/// Every route the Rocket server served, at the same path.
pub fn routes(route: &mut Router) {
    route.get("/", index::show);
    route.get("/ping", index::ping);

    route.post("/report", report::store);

    route.post("/scan", scan::store);
    route.get("/scan/tasks", scan::index);

    route.get("/scanners/{scanner}", scanner::show);
    route.get("/collections/{vendor}/{collection}", collection::show);

    route.get("/ws", worker_socket::upgrade);
}
