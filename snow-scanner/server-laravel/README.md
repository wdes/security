# snow-scanner, on Laravel for Rust

The HTTP API from `snow-scanner/src/main.rs`, ported to [Laravel for
Rust](https://laravel.com/rust/docs/installation) `0.x`. Same routes, same
answers, same tables, same worker socket — the worker crate is a path
dependency, so `../src/worker` is used as it is.

It is also the reference for the same move on `@wdes/tab-atelier`'s api crate,
which is still on Rocket. What transferred: routes at the root rather than in
an `/api` group, models as `db::FromRow` structs where the key is composite, one
service for the event fan-out, and a raw websocket where a protocol is already
spoken.

## What maps to what

| Rocket (`src/main.rs`) | here |
| --- | --- |
| `#[get("/")]` | `src/http/handlers/index.rs::show` |
| `#[get("/ping")]` | `src/http/handlers/index.rs::ping` |
| `#[post("/report")]` | `src/http/handlers/report.rs::store` |
| `#[post("/scan")]` | `src/http/handlers/scan.rs::store` |
| `#[get("/scan/tasks")]` | `src/http/handlers/scan.rs::index` |
| `#[get("/scanners/<scanner>")]` | `src/http/handlers/scanner.rs::show` |
| `#[get("/collections/<vendor>/<collection>")]` | `src/http/handlers/collection.rs::show` |
| `#[get("/ws")]` | `src/http/handlers/worker_socket.rs::upgrade` |
| `routes![]` | `src/routes/scanner.rs` |
| `models.rs` (`Scanner`, `ScanTask`) | `src/models/mod.rs` |
| `event_bus.rs` | `src/services/worker_bus.rs` |
| `server.rs` (socket loop) | `src/http/handlers/worker_socket.rs` |
| `lazy_static FORM` | `resources/views/index.html` |
| `migrations/*/up.sql` | `database/migrations/*.rs` |

The routes are mounted with `routing.routes(...)` rather than the `web` or `api`
group, so they stay at the root where they were: `/report` and `/scan` are
called by `website/script.js` and by the worker binary, and the `web` group
would add a session and CSRF token they do not send while the `api` group would
move everything under `/api`.

## Deliberate differences

- **Models are `db::FromRow` structs, not Eloquent models.** Both tables have
  composite primary keys (`scanners(ip, ip_type)`,
  `scan_tasks(task_group_id, cidr)`); a Laravel model wants one `id` column.
  A surrogate key would be a schema change the worker binary does not need, so
  the queries use the query builder. `ScannerRow::report` keeps the worker's
  rule that an address never changes scanner.
- **The worker socket is a plain Axum websocket.** The framework's broadcasting
  speaks the Pusher protocol to browsers; the workers speak their own
  `WorkerMessages` JSON. Keeping `/ws` raw means the worker crate stays
  untouched.
- **The event bus is a `broadcast` channel**, not a thread per event. Same
  fan-out, one fewer moving part; a worker that falls behind skips messages and
  picks up pending tasks on its next `GetWorkRequest`.
- **`/scanners/<name>` and `/collections/<vendor>/<file>` check the path** before
  opening it (`src/services/secure_path.rs`) instead of trusting the route
  segments. `File::new` performs no traversal checks of its own.
- **Invalid input is answered with the same sentences**, not with a validation
  error page: the browser script prints whatever comes back, so a 422 saying
  `Invalid username` is what it expects.

## Building

Same conventions as `@wdes/tab-atelier`, which is where this repo's Rust build
setup now comes from.

```sh
rustup toolchain install 1.99.1 --component rustfmt,clippy
cargo fmt -p snow-scanner-server-laravel -- --check
cargo clippy -p snow-scanner-server-laravel --all-targets --locked -- -D warnings
cargo test -p snow-scanner-server-laravel --locked
cargo build -p snow-scanner-server-laravel --release --locked
```

- **`cargo build` at the repo root does not build this crate.** `default-members`
  in `snow-scanner/Cargo.toml` stays on the Rocket server; this one needs a newer
  toolchain and libmariadb headers, so it is always `-p snow-scanner-server-laravel`.
- **`rustfmt.toml`** (edition 2024, width 120, field-init shorthand) and the
  `[lints]` block are the shared style: pedantic and nursery denied, `unsafe`,
  `unwrap` and `expect` denied. Those levels are scoped to this crate for now —
  the Rocket server and the worker predate them, so hoisting to
  `[workspace.lints]` means cleaning those two first.
- **`.cargo/config.toml` keeps `target/` on `/mnt/Cache`**, not in the checkout:
  this repo lives on `/mnt/Dev`, which runs close to full while a target
  directory is hundreds of MB of rebuildable output. It is machine-local and
  excluded via `.git/info/exclude`, the same way tab-atelier does it.
- **`cargo test` needs a database**, because the framework boots a database
  provider: `POSTGRES_*` or `DB_*` pointing at a running server, or the four
  HTTP tests fail at boot. Only `secure_path` runs standalone.

## What was checked

`cargo clippy --all-targets -- -D warnings` is clean and `cargo fmt --check`
passes on these exact files, with the lint levels above. One unit test passes;
the four integration tests compile but need the database described above.

Two substitutions were needed to reach that on this machine, and both are worth
knowing:

- **`database-postgres` instead of `database-mysql`.** `libmariadb` development
  headers are not installed and there is no passwordless sudo here, so the MySQL
  backend cannot link. The schema builder and query builder calls are identical
  on both; the feature flag is the only difference. Worth a `cargo build` against
  the real feature before releasing.
- **A stub worker crate with the real crate's public signatures**, because
  `snow-scanner-worker` pulls in Diesel with the MySQL backend and hits the same
  missing headers. That stub type-checks the Laravel-facing code; the calls into
  the worker (`ScannerNode`, `WorkerMessages`, `validate_ip`, `get_dns_rr`)
  were verified by reading the worker's source, not by the compiler.

Enforced on every pull request touching `snow-scanner/` by
`.github/workflows/rust.yml`: format, clippy with `-D warnings`, tests against a
MySQL service, and a `--locked` release build.
