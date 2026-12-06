use laravel::foundation::ApplicationBuilder;
use laravel::prelude::*;

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        // The original Rocket routes sat at the root. `.routes()` mounts at the
        // root as well, so `/report` and `/scan` keep the URLs
        // website/script.js and the worker binary already call, and they stay
        // outside the `web` and `api` groups, which would add sessions and CSRF
        // on one side and an `/api` prefix on the other.
        .with_routing(|routing, _| {
            routing.routes(crate::routes::scanner::routes);
        })
}
