use laravel::config;
use laravel::config::Env;
use laravel::config::database::{ConnectionConfig, Database};

/// The database the worker writes to, and the Diesel migrations created.
///
/// The section only declares the connection; nothing opens it until a query
/// runs. `DATABASE_URL` overrides the URL, which is how tests point at a
/// scratch database.
#[config::section]
fn database(env: &Env) -> Database {
    let mut database = Database::from_env(env);

    database
        .add_connection(
            "mysql",
            ConnectionConfig::new("mysql://snow_scanner@127.0.0.1/snow_scanner"),
        )
        .apply_env(env);

    // `Database::from_env` defaults the name to its own default; this crate has
    // one connection and it is the MySQL one unless the environment names
    // another.
    if env.get::<String>("DB_CONNECTION").is_none() {
        "mysql".clone_into(&mut database.default);
    }

    database
}
