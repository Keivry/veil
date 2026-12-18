use {
    crate::service::session_identity::AutoCompletionGuard,
    axum::{
        body::{Body, HttpBody as _},
        response::Response,
    },
    bytes::Bytes,
};

pub(crate) fn guard_response_body(resp: Response, guard: AutoCompletionGuard) -> Response {
    let (parts, body) = resp.into_parts();
    let stream = async_stream::stream! {
        let mut body = Box::pin(body);
        loop {
            let next = std::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await;
            match next {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        yield Ok::<Bytes, axum::Error>(data);
                    }
                }
                Some(Err(err)) => {
                    yield Err(err);
                    break;
                }
                None => break,
            }
        }
        guard.complete();
    };
    Response::from_parts(parts, Body::from_stream(stream))
}
