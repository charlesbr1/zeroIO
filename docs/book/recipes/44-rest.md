## Recipe : REST API (`zero-rest`)

> **Design preview.** The proposed `zero-rest` companion would add JSON, route parameters, and middleware on top of the HTTP shard.

A small REST framework — `Router` with path patterns, type-safe
extractors for query / body / path params, JSON in/out, optional
caching middleware. Ergonomically axum-shaped, structurally
zero-alloc-friendly.

<div class="recipe-views">
<div class="recipe-tabs">
  <button data-view="native" class="active">Native zero-io</button>
  <button data-view="zero-rest">zero-rest (axum-shaped)</button>
</div>

<div class="recipe-pane" data-view="native">

If you need 0 alloc on a specific endpoint — match path strings inline
in the HTTP handler.

```rust
use std::time::Duration;
use zero_io::{Io, Config, Event};

fn main() -> std::io::Result<()> {
    let mut io = Io::new(Config::default())?;
    io.http_listen("0.0.0.0:8080".parse().unwrap())?;

    loop {
        io.poll(Duration::from_millis(10))?;
        while let Some(ev) = io.next_event() {
            if let Event::HttpRequest { conn, request_id, method, path, .. } = ev {
                let resp = io.respond(conn, request_id);
                match (method, path) {
                    ("GET", p) if p.starts_with("/users/") => {
                        let id_str = &p[7..];
                        // parse u64 from id_str, build response inline
                        resp.status(200)
                            .header("content-type", "application/json")
                            .body_inline(br#"{"id":1,"name":"..."}"#)
                            .send()?;
                    }
                    ("GET", "/users") => {
                        resp.status(200)
                            .header("content-type", "application/json")
                            .body_inline(b"[]")
                            .send()?;
                    }
                    _ => { resp.status(404).body_inline(b"not found").send()?; }
                }
            }
        }
    }
}
```

This is the bottom-of-the-stack form. Fine for 5-10 routes ;
unmaintainable past that. Use `zero-rest` for real API surfaces.

</div>

<div class="recipe-pane" data-view="zero-rest" hidden>

```rust
use zero_rest::{Router, Json, Path, Query};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct CreateUser { name: String, email: String }
#[derive(Serialize)]
struct User { id: u64, name: String, email: String }
#[derive(Deserialize)]
struct ListParams { limit: Option<u32> }

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new()
        .get("/users", list_users)
        .get("/users/{id}", get_user)
        .post("/users", create_user);
    zero_rest::serve(app, "0.0.0.0:8080".parse().unwrap()).await
}

async fn list_users(Query(p): Query<ListParams>) -> Json<Vec<User>> {
    Json(vec![/* ... */])
}
async fn get_user(Path(id): Path<u64>) -> Result<Json<User>, zero_rest::Error> {
    Ok(Json(User { id, name: "...".into(), email: "...".into() }))
}
async fn create_user(Json(req): Json<CreateUser>) -> Json<User> {
    Json(User { id: 1, name: req.name, email: req.email })
}
```

`zero-rest` is ~640 B alloc per request (the route table + extractor
overhead). For the genuine hot path, drop to native HTTP. For
everything else this is the recommended shape.

</div>
</div>

### Middleware

`zero-rest` exposes a tower-compat middleware chain with native
zero-alloc adapters for the common cases :

- **CORS** — `Cors::permissive()` or `Cors::with_origins(&[...])`.
- **Auth** — `Auth::bearer(|token| async { ... })`. Header-only, no
  body parsing on the auth path.
- **Tracing** — `Tracing::new()` emits structured spans per request.
- **Compression** — automatic via `OutputFilter::Zstd` / `Gzip` based
  on `Accept-Encoding`.
- **Cache** — `CacheMiddleware::new(CacheStore::file("./cache"))` for
  proxy-cache use. Stale-while-revalidate, cache-lock for thundering
  herd protection.

### Path patterns

`zero-rest` uses `matchit` (the same router axum uses). Patterns :

- `/users` — literal
- `/users/{id}` — path param
- `/users/{id}/posts/{post_id}` — multiple
- `/files/*path` — catch-all (rest of path captured)

Path matching is O(log n) on the route count and 0 alloc per request.

### When zero-rest, when raw HTTP

Use `zero-rest` when : you have ≥ 10 routes, you want async handlers,
you want middleware, you want familiar JSON ergonomics. 95% of REST APIs.

Use raw HTTP when : your path is genuinely the bottleneck (1M+ req/s
on one route, every nanosecond counts), you don't want any allocation
not under your direct control. Niche.
