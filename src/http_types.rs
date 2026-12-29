//! Shared HTTP request/response types for the xhttp H2/H3 layers
//! (`h2conn`, `h3conn`). One exchange = one HTTP request stream:
//! request head + upload body, response head + download body.
//! Bodies are plain `AsyncRead`/`AsyncWrite` so the xhttp session
//! glue can pump them without knowing the HTTP version.

use crate::core::BoxStream;
use anyhow::Result;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

#[derive(Clone, Debug, Default)]
pub struct HttpRequest {
    pub method: String,
    /// Path including query string, e.g. `/xh/session/3?x=1`.
    pub path: String,
    /// `:authority` / Host value.
    pub authority: String,
    /// Regular headers, lowercase names preferred (H2/H3 require it).
    pub headers: Vec<(String, String)>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone, Debug, Default)]
pub struct HttpResponseHead {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

impl HttpResponseHead {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Boxed future resolving to an HTTP response head and its body stream.
pub type ResponseFuture =
    Pin<Box<dyn Future<Output = Result<(HttpResponseHead, BoxStream)>> + Send>>;

/// Boxed callback used by a server handler to send response headers and obtain the body stream.
pub type RespondFn = Box<dyn FnOnce(u16, Vec<(String, String)>) -> Result<BoxStream> + Send>;

/// Client side of one exchange. `send_body` writes the request body
/// (shutdown = end of body); `response` resolves to the response
/// head plus the response body stream. For `end_of_stream` requests
/// (no body, e.g. GET download leg) `send_body` is already finished.
pub struct ClientExchange {
    pub send_body: BoxStream,
    pub response: ResponseFuture,
}

/// Server side of one exchange. Call `respond` exactly once with
/// the status/headers; it returns the response body stream
/// (shutdown = end of body). `recv_body` is the request body.
pub struct ServerExchange {
    pub request: HttpRequest,
    pub recv_body: BoxStream,
    pub respond: RespondFn,
}

/// Server request handler: invoked once per request stream.
/// Must not block; spawn for long-lived exchanges.
pub type ServerHandler = Arc<dyn Fn(ServerExchange) + Send + Sync>;

/// HTTP/2 connection parameters (from Xray `h2Params`, Go
/// `http.HTTP2Config`). `None` fields keep kernel defaults.
#[derive(Clone, Copy, Debug, Default)]
pub struct H2ConnParams {
    pub max_concurrent_streams: Option<u32>,
    pub max_decoder_header_table_size: Option<u32>,
    pub max_encoder_header_table_size: Option<u32>,
    pub max_read_frame_size: Option<u32>,
    pub max_receive_buffer_per_connection: Option<u32>,
    pub max_receive_buffer_per_stream: Option<u32>,
}
