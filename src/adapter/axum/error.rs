use axum::{
    Json,
    response::{IntoResponse, Response},
};

use crate::{error::AppError, handler::HttpReply};

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let reply = self.into_http_reply();
        let mut resp = (reply.status, Json(reply.body)).into_response();
        for (name, value) in reply.headers {
            resp.headers_mut().insert(name, value);
        }
        resp
    }
}

impl IntoResponse for HttpReply {
    fn into_response(self) -> Response {
        let mut response = (self.status, self.body).into_response();
        let headers = response.headers_mut();
        for (name, value) in self.headers {
            headers.append(name, value);
        }
        response
    }
}
