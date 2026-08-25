use std::{
    collections::HashMap,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::SystemTime,
};

use rocket::{
    Catcher, Request, Route,
    fs::NamedFile,
    http::ContentType,
    request::{FromRequest, Outcome},
    response::{self, Redirect, Responder, Response, content::RawCss as Css, content::RawHtml as Html},
    serde::json::Json,
};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, core::now},
    auth::decode_file_download,
    crypto::sha256_hex,
    db::{
        DbConn,
        models::{AttachmentId, CipherId},
    },
    error::Error,
    util::{Cached, EtagCached},
};

pub fn routes() -> Vec<Route> {
    // If adding more routes here, consider also adding them to
    // crate::utils::LOGGED_ROUTES to make sure they appear in the log
    let mut routes = routes![attachments, alive, alive_head, static_files];
    if CONFIG.web_vault_enabled() {
        routes.append(&mut routes![
            web_index,
            web_index_direct,
            web_index_head,
            app_id,
            apple_app_site_association,
            web_files,
            vaultwarden_css
        ]);
    }

    #[cfg(debug_assertions)]
    if CONFIG.reload_templates() {
        routes.append(&mut routes![static_files_dev]);
    }

    routes
}

pub fn catchers() -> Vec<Catcher> {
    if CONFIG.web_vault_enabled() {
        catchers![not_found]
    } else {
        catchers![]
    }
}

#[catch(404)]
fn not_found() -> ApiResult<Html<String>> {
    // Return the page
    let json = json!({
        "urlpath": CONFIG.domain_path()
    });
    let text = CONFIG.render_template("404", &json)?;
    Ok(Html(text))
}

struct CssCache {
    css: String,
    etag: String,
}

static CSS_CACHE: RwLock<Option<Arc<CssCache>>> = RwLock::new(None);

pub fn invalidate_css_cache() {
    *CSS_CACHE.write().unwrap() = None;
}

#[get("/css/vaultwarden.css")]
fn vaultwarden_css() -> EtagCached<Css<String>> {
    // If reload_templates is false, and we already have the CSS Cached, return this
    if !CONFIG.reload_templates()
        && let Some(cached) = CSS_CACHE.read().unwrap().as_ref()
    {
        return EtagCached::new(Css(cached.css.clone()), &cached.etag);
    }

    // Else, there is either no cache, or reload_templates is true and we need to rebuild the CSS
    let css_options = json!({
        "emergency_access_allowed": CONFIG.emergency_access_allowed(),
        "load_user_scss": true,
        "mail_2fa_enabled": CONFIG._enable_email_2fa(),
        "mail_enabled": CONFIG.mail_enabled(),
        "sends_allowed": CONFIG.sends_allowed(),
        "remember_2fa_disabled": CONFIG.disable_2fa_remember(),
        "password_hints_allowed": CONFIG.password_hints_allowed(),
        "signup_disabled": CONFIG.is_signup_disabled(),
        "sso_enabled": CONFIG.sso_enabled(),
        "sso_only": CONFIG.sso_enabled() && CONFIG.sso_only(),
        "webauthn_2fa_supported": CONFIG.is_webauthn_2fa_supported(),
        "yubico_enabled": CONFIG._enable_yubico() && CONFIG.yubico_client_id().is_some() && CONFIG.yubico_secret_key().is_some(),
    });

    let scss = match CONFIG.render_template("scss/vaultwarden.scss", &css_options) {
        Ok(t) => t,
        Err(e) => {
            // Something went wrong loading the template. Use the fallback
            warn!("Loading scss/vaultwarden.scss.hbs or scss/user.vaultwarden.scss.hbs failed. {e}");
            CONFIG
                .render_fallback_template("scss/vaultwarden.scss", &css_options)
                .expect("Fallback scss/vaultwarden.scss.hbs to render")
        }
    };

    let css = match grass_compiler::from_string(
        scss,
        &grass_compiler::Options::default().style(grass_compiler::OutputStyle::Compressed),
    ) {
        Ok(css) => css,
        Err(e) => {
            // Something went wrong compiling the scss. Use the fallback
            warn!("Compiling the Vaultwarden SCSS styles failed. {e}");
            let mut css_options = css_options;
            css_options["load_user_scss"] = json!(false);
            let scss = CONFIG
                .render_fallback_template("scss/vaultwarden.scss", &css_options)
                .expect("Fallback scss/vaultwarden.scss.hbs to render");
            grass_compiler::from_string(
                scss,
                &grass_compiler::Options::default().style(grass_compiler::OutputStyle::Compressed),
            )
            .expect("SCSS to compile")
        }
    };

    let etag = sha256_hex(css.as_bytes());
    let cached = Arc::new(CssCache {
        css,
        etag,
    });

    if !CONFIG.reload_templates() {
        *CSS_CACHE.write().unwrap() = Some(Arc::clone(&cached));
    }

    // Etag Caching will let the browser send us an etag to verify and send new content if needed
    EtagCached::new(Css(cached.css.clone()), &cached.etag)
}

/// Which compressed response encodings the client is willing to receive.
pub struct AcceptEncoding {
    gzip: bool,
    brotli: bool,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for AcceptEncoding {
    type Error = ();

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let accepts = req.headers().get_one("accept-encoding").unwrap_or_default().to_ascii_lowercase();
        let mut gzip = false;
        let mut brotli = false;
        for e in accepts.split(',') {
            match e.split(';').next().unwrap_or_default().trim() {
                "gzip" | "*" => gzip = true,
                "br" => brotli = true,
                _ => (),
            }
        }
        Outcome::Success(AcceptEncoding {
            gzip,
            brotli,
        })
    }
}

// File extensions that compress well. Already-compressed formats (woff2, png, jpg, ...) are excluded.
const COMPRESSIBLE_EXTENSIONS: &[&str] =
    &["js", "css", "html", "json", "svg", "wasm", "ttf", "otf", "xml", "txt", "map", "webmanifest", "ico"];

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Encoding {
    Gzip,
    Brotli,
}

impl Encoding {
    fn header_value(self) -> &'static str {
        match self {
            Encoding::Gzip => "gzip",
            Encoding::Brotli => "br",
        }
    }
}

struct CompressedEntry {
    mtime: SystemTime,
    data: Arc<Vec<u8>>,
}

// In-memory cache of compressed static files, validated against the file's mtime
// so a web-vault upgrade in place is picked up without a restart.
static COMPRESSED_CACHE: RwLock<Option<HashMap<(PathBuf, Encoding), Arc<CompressedEntry>>>> = RwLock::new(None);

fn cached_compressed(path: &Path, encoding: Encoding, mtime: SystemTime) -> Option<Arc<Vec<u8>>> {
    let guard = COMPRESSED_CACHE.read().unwrap();
    let entry = guard.as_ref()?.get(&(path.to_path_buf(), encoding))?;
    if entry.mtime == mtime {
        Some(Arc::clone(&entry.data))
    } else {
        None
    }
}

fn store_compressed(path: PathBuf, encoding: Encoding, mtime: SystemTime, data: Arc<Vec<u8>>) {
    let mut guard = COMPRESSED_CACHE.write().unwrap();
    guard.get_or_insert_with(HashMap::new).insert(
        (path, encoding),
        Arc::new(CompressedEntry {
            mtime,
            data,
        }),
    );
}

fn compress_bytes(contents: &[u8], encoding: Encoding) -> std::io::Result<Vec<u8>> {
    match encoding {
        Encoding::Gzip => {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::with_capacity(contents.len() / 3), flate2::Compression::best());
            encoder.write_all(contents).and_then(|()| encoder.finish())
        }
        Encoding::Brotli => {
            let mut out = Vec::with_capacity(contents.len() / 3);
            let params = brotli::enc::BrotliEncoderParams {
                quality: 11,
                lgwin: 24,
                ..Default::default()
            };
            brotli::BrotliCompress(&mut std::io::Cursor::new(contents), &mut out, &params)?;
            Ok(out)
        }
    }
}

/// A static file that is served compressed when the client accepts it and the
/// format benefits from compression, and as a plain file otherwise.
enum WebFile {
    Plain(NamedFile),
    Bytes(ContentType, Arc<Vec<u8>>),
    Compressed(Option<ContentType>, Encoding, Arc<Vec<u8>>),
}

impl<'r> Responder<'r, 'static> for WebFile {
    fn respond_to(self, request: &'r Request<'_>) -> response::Result<'static> {
        let mut res = match self {
            WebFile::Plain(file) => file.respond_to(request)?,
            WebFile::Bytes(content_type, data) => Response::build()
                .header(content_type)
                .sized_body(data.len(), std::io::Cursor::new(data.to_vec()))
                .finalize(),
            WebFile::Compressed(content_type, encoding, data) => {
                let mut builder = Response::build();
                if let Some(ct) = content_type {
                    builder.header(ct);
                }
                builder
                    .raw_header("Content-Encoding", encoding.header_value())
                    .sized_body(data.len(), std::io::Cursor::new(data.to_vec()));
                builder.finalize()
            }
        };
        res.set_raw_header("Vary", "Accept-Encoding");
        Ok(res)
    }
}

/// Serve an in-memory body, compressed for clients that accept it, caching the
/// compressed variant under the given cache key + mtime.
async fn serve_bytes_compressed(
    cache_key: PathBuf,
    content_type: ContentType,
    data: Arc<Vec<u8>>,
    mtime: SystemTime,
    accept: &AcceptEncoding,
) -> Option<WebFile> {
    let encoding = match (accept.brotli, accept.gzip) {
        (true, _) => Some(Encoding::Brotli),
        (false, true) => Some(Encoding::Gzip),
        _ => None,
    };
    if let Some(encoding) = encoding {
        if let Some(compressed) = cached_compressed(&cache_key, encoding, mtime) {
            return Some(WebFile::Compressed(Some(content_type), encoding, compressed));
        }
        let to_compress = Arc::clone(&data);
        let compressed = tokio::task::spawn_blocking(move || compress_bytes(&to_compress, encoding)).await;
        if let Ok(Ok(compressed)) = compressed {
            let compressed = Arc::new(compressed);
            store_compressed(cache_key, encoding, mtime, Arc::clone(&compressed));
            return Some(WebFile::Compressed(Some(content_type), encoding, compressed));
        }
    }
    Some(WebFile::Bytes(content_type, data))
}

async fn open_web_file(path: PathBuf, accept: &AcceptEncoding) -> Option<WebFile> {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_ascii_lowercase();
    let encoding = match (accept.brotli, accept.gzip) {
        (true, _) => Some(Encoding::Brotli),
        (false, true) => Some(Encoding::Gzip),
        _ => None,
    };
    if let Some(encoding) = encoding
        && COMPRESSIBLE_EXTENSIONS.contains(&ext.as_str())
    {
        // Canonicalize so path traversal cannot escape the web-vault folder via the cache either.
        if let Ok(canonical) = tokio::fs::canonicalize(&path).await
            && let Ok(meta) = tokio::fs::metadata(&canonical).await
            && meta.is_file()
            && let Ok(mtime) = meta.modified()
        {
            let content_type = ContentType::from_extension(&ext);
            if let Some(data) = cached_compressed(&canonical, encoding, mtime) {
                return Some(WebFile::Compressed(content_type, encoding, data));
            }
            if let Ok(contents) = tokio::fs::read(&canonical).await {
                let compressed = tokio::task::spawn_blocking(move || compress_bytes(&contents, encoding)).await;
                if let Ok(Ok(data)) = compressed {
                    let data = Arc::new(data);
                    store_compressed(canonical, encoding, mtime, Arc::clone(&data));
                    return Some(WebFile::Compressed(content_type, encoding, data));
                }
            }
        }
    }
    NamedFile::open(&path).await.ok().map(WebFile::Plain)
}

struct IndexCache {
    mtime: SystemTime,
    html: Arc<Vec<u8>>,
}

static INDEX_CACHE: RwLock<Option<Arc<IndexCache>>> = RwLock::new(None);

/// Resources the web-vault only discovers after the main bundle has downloaded and
/// executed: the lazy entry-route chunk, the SDK wasm module it pulls in, and the
/// locale bundle. Preloading them lets the browser fetch them in parallel with the
/// app bundles instead of sequentially afterwards.
async fn late_discovered_preloads(vault_folder: &Path) -> String {
    let mut tags = String::new();

    // The wasm binary module(s) at the top level of the web-vault
    if let Ok(mut dir) = tokio::fs::read_dir(vault_folder).await {
        while let Ok(Some(entry)) = dir.next_entry().await {
            let name = entry.file_name();
            let name = name.to_string_lossy().into_owned();
            if name.ends_with(".module.wasm") {
                tags.push_str(&format!("<link rel=\"preload\" href=\"{name}\" as=\"fetch\" crossorigin=\"anonymous\"/>"));
            } else if name.starts_with("368.") && name.ends_with(".js") && !name.ends_with(".js.map") {
                // The lazily-loaded entry-route chunk that wraps the wasm module
                tags.push_str(&format!("<link rel=\"preload\" href=\"{name}\" as=\"script\"/>"));
            }
        }
    }

    // The text font, discovered only after the main stylesheet downloads and parses
    if let Ok(mut dir) = tokio::fs::read_dir(vault_folder.join("fonts")).await {
        while let Ok(Some(entry)) = dir.next_entry().await {
            let name = entry.file_name();
            let name = name.to_string_lossy().into_owned();
            if name.starts_with("inter.") && name.ends_with(".woff2") {
                tags.push_str(&format!(
                    "<link rel=\"preload\" href=\"fonts/{name}\" as=\"font\" type=\"font/woff2\" crossorigin=\"anonymous\"/>"
                ));
            }
        }
    }

    // The locale bundle, fetched with a cache-busting tag embedded in the main bundle
    if let Ok(mut dir) = tokio::fs::read_dir(vault_folder.join("app")).await {
        while let Ok(Some(entry)) = dir.next_entry().await {
            let name = entry.file_name();
            let name = name.to_string_lossy().into_owned();
            if name.starts_with("main.") && name.ends_with(".js") && !name.ends_with(".js.map") {
                if let Ok(main_js) = tokio::fs::read_to_string(entry.path()).await
                    && let Some(idx) = main_js.find("messages.json?cache=")
                {
                    let tag: String = main_js[idx + "messages.json?cache=".len()..]
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric())
                        .collect();
                    tags.push_str(&format!(
                        "<link rel=\"preload\" href=\"locales/en/messages.json?cache={tag}\" as=\"fetch\" crossorigin=\"anonymous\"/>"
                    ));
                }
                break;
            }
        }
    }

    tags
}

#[get("/")]
async fn web_index(encoding: AcceptEncoding) -> Cached<Option<WebFile>> {
    let vault_folder = PathBuf::from(CONFIG.web_vault_folder());
    let index_path = vault_folder.join("index.html");

    let Ok(meta) = tokio::fs::metadata(&index_path).await else {
        return Cached::short(None, false);
    };
    let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);

    let cached = { INDEX_CACHE.read().unwrap().as_ref().filter(|c| c.mtime == mtime).map(|c| Arc::clone(&c.html)) };
    let html = match cached {
        Some(html) => html,
        None => {
            let Ok(raw) = tokio::fs::read_to_string(&index_path).await else {
                return Cached::short(None, false);
            };
            let rewritten = match raw.find("</head>") {
                Some(idx) => {
                    let mut html = raw.clone();
                    html.insert_str(idx, &late_discovered_preloads(&vault_folder).await);
                    html
                }
                None => raw,
            };
            let html = Arc::new(rewritten.into_bytes());
            *INDEX_CACHE.write().unwrap() = Some(Arc::new(IndexCache {
                mtime,
                html: Arc::clone(&html),
            }));
            html
        }
    };

    Cached::short(serve_bytes_compressed(index_path, ContentType::HTML, html, mtime, &encoding).await, false)
}

// Make sure that `/index.html` redirect to actual domain path.
// If not, this might cause issues with the web-vault
#[get("/index.html")]
fn web_index_direct() -> Redirect {
    Redirect::to(format!("{}/", CONFIG.domain_path()))
}

#[head("/")]
fn web_index_head() -> EmptyResult {
    // Add an explicit HEAD route to prevent uptime monitoring services from
    // generating "No matching routes for HEAD /" error messages.
    //
    // Rocket automatically implements a HEAD route when there's a matching GET
    // route, but relying on this behavior also means a spurious error gets
    // logged due to <https://github.com/SergioBenitez/Rocket/issues/1098>.
    Ok(())
}

#[get("/app-id.json")]
fn app_id() -> Cached<(ContentType, Json<Value>)> {
    let content_type = ContentType::new("application", "fido.trusted-apps+json");

    Cached::long(
        (
            content_type,
            Json(json!({
            "trustedFacets": [
                {
                "version": { "major": 1, "minor": 0 },
                "ids": [
                    // Per <https://fidoalliance.org/specs/fido-v2.0-id-20180227/fido-appid-and-facets-v2.0-id-20180227.html#determining-the-facetid-of-a-calling-application>:
                    //
                    // "In the Web case, the FacetID MUST be the Web Origin [RFC6454]
                    // of the web page triggering the FIDO operation, written as
                    // a URI with an empty path. Default ports are omitted and any
                    // path component is ignored."
                    //
                    // This leaves it unclear as to whether the path must be empty,
                    // or whether it can be non-empty and will be ignored. To be on
                    // the safe side, use a proper web origin (with empty path).
                    &CONFIG.domain_origin(),
                    "ios:bundle-id:com.8bit.bitwarden",
                    "android:apk-key-hash:dUGFzUzf3lmHSLBDBIv+WaFyZMI" ]
                }]
            })),
        ),
        true,
    )
}

#[get("/.well-known/apple-app-site-association")]
fn apple_app_site_association() -> Cached<(ContentType, Json<Value>)> {
    Cached::long(
        (
            ContentType::JSON,
            Json(json!({
                "webcredentials": {
                    "apps": [
                        "LTZ2PFU5D6.com.8bit.bitwarden",
                        "LTZ2PFU5D6.com.8bit.bitwarden.beta"
                    ]
                }
            })),
        ),
        true,
    )
}

#[get("/<p..>", rank = 10)] // Only match this if the other routes don't match
async fn web_files(p: PathBuf, encoding: AcceptEncoding) -> Cached<Option<WebFile>> {
    Cached::long(open_web_file(Path::new(&CONFIG.web_vault_folder()).join(p), &encoding).await, true)
}

#[get("/attachments/<cipher_id>/<file_id>?<token>")]
async fn attachments(cipher_id: CipherId, file_id: AttachmentId, token: String) -> Option<NamedFile> {
    let Ok(claims) = decode_file_download(&token) else {
        return None;
    };
    if claims.sub != cipher_id || claims.file_id != file_id {
        return None;
    }

    NamedFile::open(Path::new(&CONFIG.attachments_folder()).join(cipher_id.as_ref()).join(file_id.as_ref())).await.ok()
}

// We use DbConn here to let the alive healthcheck also verify the database connection.
#[get("/alive")]
fn alive(_conn: DbConn) -> Json<String> {
    now()
}

#[head("/alive")]
fn alive_head(_conn: DbConn) -> EmptyResult {
    // Avoid logging spurious "No matching routes for HEAD /alive" errors
    // due to <https://github.com/SergioBenitez/Rocket/issues/1098>.
    Ok(())
}

// This endpoint/function is used during development and development only.
// It allows to easily develop the admin interface by always loading the files from disk instead from a slice of bytes
// This will only be active during a debug build and only when `RELOAD_TEMPLATES` is set to `true`
// NOTE: Do not forget to add any new files added to the `static_files` function below!
#[cfg(debug_assertions)]
#[get("/vw_static/<filename>", rank = 1)]
pub async fn static_files_dev(filename: PathBuf) -> Option<NamedFile> {
    warn!("LOADING STATIC FILES FROM DISK");
    let file = filename.to_str().unwrap_or_default();
    let ext = filename.extension().unwrap_or_default();

    let path = if ext == "png" || ext == "svg" {
        tokio::fs::canonicalize(Path::new(file!()).parent().unwrap().join("../static/images/").join(file)).await
    } else {
        tokio::fs::canonicalize(Path::new(file!()).parent().unwrap().join("../static/scripts/").join(file)).await
    };

    if let Ok(path) = path {
        return NamedFile::open(path).await.ok();
    }
    None
}

#[get("/vw_static/<filename>", rank = 2)]
pub fn static_files(filename: &str) -> Result<(ContentType, &'static [u8]), Error> {
    match filename {
        "404.png" => Ok((ContentType::PNG, include_bytes!("../static/images/404.png"))),
        "mail-github.png" => Ok((ContentType::PNG, include_bytes!("../static/images/mail-github.png"))),
        "logo-gray.png" => Ok((ContentType::PNG, include_bytes!("../static/images/logo-gray.png"))),
        "error-x.svg" => Ok((ContentType::SVG, include_bytes!("../static/images/error-x.svg"))),
        "hibp.png" => Ok((ContentType::PNG, include_bytes!("../static/images/hibp.png"))),
        "vaultwarden-icon.png" => Ok((ContentType::PNG, include_bytes!("../static/images/vaultwarden-icon.png"))),
        "vaultwarden-favicon.png" => Ok((ContentType::PNG, include_bytes!("../static/images/vaultwarden-favicon.png"))),
        "404.css" => Ok((ContentType::CSS, include_bytes!("../static/scripts/404.css"))),
        "admin.css" => Ok((ContentType::CSS, include_bytes!("../static/scripts/admin.css"))),
        "admin.js" => Ok((ContentType::JavaScript, include_bytes!("../static/scripts/admin.js"))),
        "admin_settings.js" => Ok((ContentType::JavaScript, include_bytes!("../static/scripts/admin_settings.js"))),
        "admin_users.js" => Ok((ContentType::JavaScript, include_bytes!("../static/scripts/admin_users.js"))),
        "admin_organizations.js" => {
            Ok((ContentType::JavaScript, include_bytes!("../static/scripts/admin_organizations.js")))
        }
        "admin_diagnostics.js" => {
            Ok((ContentType::JavaScript, include_bytes!("../static/scripts/admin_diagnostics.js")))
        }
        "bootstrap.css" => Ok((ContentType::CSS, include_bytes!("../static/scripts/bootstrap.css"))),
        "bootstrap.bundle.js" => Ok((ContentType::JavaScript, include_bytes!("../static/scripts/bootstrap.bundle.js"))),
        "jdenticon-3.3.0.js" => Ok((ContentType::JavaScript, include_bytes!("../static/scripts/jdenticon-3.3.0.js"))),
        "datatables.js" => Ok((ContentType::JavaScript, include_bytes!("../static/scripts/datatables.js"))),
        "datatables.css" => Ok((ContentType::CSS, include_bytes!("../static/scripts/datatables.css"))),
        "jquery-4.0.0.slim.js" => {
            Ok((ContentType::JavaScript, include_bytes!("../static/scripts/jquery-4.0.0.slim.js")))
        }
        _ => err!(format!("Static file not found: {filename}")),
    }
}
