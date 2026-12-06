use laravel::prelude::*;

use crate::http::handlers::index;

/// The routes for this app.
pub fn routes(route: &mut Router) {
    route.get("/", index::show);
    route.get("/ping", index::ping);
}
