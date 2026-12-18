//! The errors of the control protocol.
//!
//! Every error here is an answer the server sends, never a panic: the Go
//! original turns a failed registration into an HTTP 200 with the `Error`
//! field of the `RegisterResponse` set (`hscontrol/noise.go:1085-1113`), and a
//! failed handshake into an unauthenticated `MessageType::Error` frame
//! (`controlbase.Server`'s `sendErr`, `control/controlbase/handshake.go:212`).

/// An error of the control protocol.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The handshake could not be parsed, or the Noise IK handshake failed.
    ///
    /// The server answers it with an unauthenticated error frame, which the
    /// client reports as `server error: %q`.
    #[error("handshake failed: {0}")]
    Handshake(String),

    /// The capability version of the client is below the floor.
    #[error("unsupported client version: {0}")]
    UnsupportedVersion(String),

    /// The IO failed.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// A JSON document could not be encoded or decoded.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// The handshake header was not valid base64.
    #[error("invalid handshake header: {0}")]
    Base64(String),

    /// A zstd frame could not be built.
    #[error("zstd error: {0}")]
    Zstd(String),

    /// The control key's file could not be read as a `key.MachinePrivate`.
    #[error("key file error: {0}")]
    KeyFile(String),

    /// The HTTP response could not be built.
    #[error("http error: {0}")]
    Http(String),
}

impl Error {
    /// The message the client is told.
    ///
    /// The Go client prints the error frame's text as `server error: %q`, so
    /// the text must not carry anything the client should not see.
    #[must_use]
    pub fn message(&self) -> String {
        self.to_string()
    }
}

/// The result of this crate.
pub type Result<T> = std::result::Result<T, Error>;
