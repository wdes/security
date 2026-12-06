use laravel::view::Html;

const INDEX_HTML: &str = include_str!("../../../resources/views/index.html");

/// `GET /` — the same template the Rocket server returned.
pub async fn show() -> Html {
    Html::raw(INDEX_HTML)
}

/// `GET /ping` — the uptime check, unchanged including its answer.
pub async fn ping() -> &'static str {
    "pong"
}
