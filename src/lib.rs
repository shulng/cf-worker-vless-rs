//! VLESS proxy worker entry point.

mod protocol;
mod relay;
mod replay;
mod response;
mod shared;
mod workers;

use std::ops::Not;

use web_sys::BinaryType;
use worker::{Context, Env, Request, Response, Result, WebSocketPair, event};

#[event(fetch)]
async fn fetch(req: Request, _env: Env, _ctx: Context) -> Result<Response> {
    let is_websocket = req
        .headers()
        .get("Upgrade")?
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
    if is_websocket.not() {
        return Response::error("Not found", 404);
    }

    let fallback_host = req
        .url()?
        .query_pairs()
        .find(|(name, _)| name == "ip")
        .map(|(_, value)| value.into_owned())
        .filter(|value| value.is_empty().not());
    let early_data = req.headers().get("Sec-WebSocket-Protocol")?;
    let WebSocketPair { client, server } = WebSocketPair::new()?;
    server.as_ref().set_binary_type(BinaryType::Arraybuffer);
    server.accept()?;
    let response = Response::from_websocket(client)?;

    wasm_bindgen_futures::spawn_local(async move {
        let close_code = match workers::serve(&server, early_data, fallback_host.as_deref()).await {
            Ok(()) => 1000,
            Err(error) => {
                worker::console_error!("tunnel: {}", error);
                1011
            }
        };
        let _ = server.close::<&str>(Some(close_code), None);
    });
    Ok(response)
}
