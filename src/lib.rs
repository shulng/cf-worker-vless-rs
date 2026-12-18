mod protocol;
mod relay;
mod replay;
mod response;
mod runtime;
mod transport;
mod websocket;

use web_sys::BinaryType;
use worker::{event, Context, Env, Request, Response, Result, WebSocketPair};

#[event(fetch)]
async fn fetch(req: Request, _env: Env, ctx: Context) -> Result<Response> {
    let is_websocket = req
        .headers()
        .get("Upgrade")?
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
    if !is_websocket {
        return Response::error("Not found", 404);
    }

    let fallback_host = req
        .url()?
        .query_pairs()
        .find(|(name, _)| name == "ip")
        .map(|(_, value)| value.into_owned())
        .filter(|value| !value.is_empty());
    let early_data = req.headers().get("Sec-WebSocket-Protocol")?;
    let WebSocketPair { client, server } = WebSocketPair::new()?;
    server.as_ref().set_binary_type(BinaryType::Arraybuffer);
    server.accept()?;
    let mut response = Response::from_websocket(client)?;
    if let Some(protocol) = early_data
        .as_deref()
        .and_then(protocol::early_data_subprotocol)
    {
        response
            .headers_mut()
            .set("Sec-WebSocket-Protocol", protocol)?;
    }

    ctx.wait_until(async move {
        let close_code = match runtime::serve(&server, early_data, fallback_host.as_deref()).await {
            Ok(()) => 1000,
            Err(error) => {
                worker::console_error!("VLESS tunnel: {}", error);
                1011
            }
        };
        let _ = server.close::<&str>(Some(close_code), None);
    });
    Ok(response)
}
