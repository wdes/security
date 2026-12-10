# Snow scanner

This project name is inspired by the Netflix series "The Snowpiercer"

## Database

Nothing in the Rust crates runs migrations: the Rocket binary has no subcommand
for it and diesel's migration runner is not linked in. The package ships the
schema under `/usr/share/snow-scanner/migrations/` and an operator applies it:

```sh
for f in /usr/share/snow-scanner/migrations/*.sql; do
    mariadb --host="$DB_HOST" --user="$DB_USER" -p "$DB_NAME" < "$f"
done
```

`scripts/check-deb.sh` does exactly this in CI, so the packaged files are known
to apply.

## Run it

```sh
SERVER_ADDRESS="127.0.0.1:8777" \
DB_URL="mysql://db-user:db-pass@db-server/db-snow-scanner" \
STATIC_DATA_DIR="$PWD/../data" \
cargo run --release
```

This is the Rocket server. A Laravel for Rust port of the same API lives in
[`server-laravel/`](server-laravel/README.md); it is a workspace member but not a
default one, so the command above still builds this binary:

```sh
cargo build -p snow-scanner-server-laravel --release
```

## Workspace layout

- `.` — the Rocket server (default member)
- `src/worker` — the scanning worker and its scanners
- `server-laravel` — the same API on [Laravel for
  Rust](https://laravel.com/rust/docs/installation), in progress

## Run in production

The env file located at `/etc/snow-scanner/.env`:

```env
# Your public IP
SERVER_ADDRESS="[2a10:ffff:ff:ff:fff::1]:80"
DB_URL="mysql://db-user:db-pass@db-server/db-snow-scanner"
STATIC_DATA_DIR="/usr/share/snow-scanner/data"
# Adjust this
ROCKET_LOG_LEVEL="debug"
ROCKET_PROFILE="debug"
# Setup TLS
ROCKET_TLS='{certs="/etc/ssl/certs/cert.pem",key="/etc/ssl/private/key.pem", mutual={ca_certs="/etc/ssl/certs/cloudflare.crt",mandatory=true}}'
```

## Make a new release

Pre-requirements: `cargo install cargo-deb`

- Bump `Cargo.toml`
- Commit it
- Run `cd snow-scanner`
- Run `cargo update`
- Commit the changes to the lockfile
- Run tests `cargo test`
- Run `cargo deb`
- Run `./debian/upload.sh target/debian/snow-scanner_1.1.0-1_amd64.deb`
- Run `git tag -a -s -m "snow-scanner/1.1.0" snow-scanner/1.1.0`
- Check `debdiff ../../snow-scanner_1.0.0-1_amd64.deb target/debian/snow-scanner_1.1.0-1_amd64.deb`
