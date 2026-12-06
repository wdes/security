use laravel::testing::prelude::*;

use app::services::secure_path;

#[laravel::test]
async fn ping_answers_pong(app: Application) {
    app.get("/ping").await.assert_ok().assert_see("pong");
}

#[laravel::test]
async fn report_rejects_something_that_is_not_an_address(app: Application) {
    app.post("/report")
        .form([("ip", "not an address")])
        .await
        .assert_status(422)
        .assert_see("Invalid IP address");
}

#[laravel::test]
async fn scan_refuses_a_short_username(app: Application) {
    app.post("/scan")
        .form([("username", "bob"), ("ips", "203.0.113.0/24")])
        .await
        .assert_status(422)
        .assert_see("Invalid username");
}

#[laravel::test]
async fn scan_refuses_an_unparseable_range(app: Application) {
    app.post("/scan")
        .form([("username", "william"), ("ips", "203.0.113.0/24\nnot-a-network")])
        .await
        .assert_status(422)
        .assert_see("Invalid value: not-a-network");
}

#[laravel::test]
fn path_segments_cannot_walk_up() {
    let base = "/var/lib/snow-scanner/data";

    assert!(secure_path::resolve(base, &["collections", "..", "etc"]).is_none());
    assert!(secure_path::resolve(base, &["collections", "wdes", "../.."]).is_none());
    assert!(secure_path::resolve(base, &["collections", "wdes", "/etc/passwd"]).is_none());
}
