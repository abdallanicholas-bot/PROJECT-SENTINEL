//! Application-wide error type. Every fallible core operation returns [`Result`],
//! and errors serialise to a `{ code, message }` object for the interface.
use serde::ser::SerializeStruct;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("file system error: {0}")]
    Io(#[from] std::io::Error),
    #[error("data format error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("network error: {0}")]
    Network(String),
    #[error("{0} is unavailable: {1}")]
    Unavailable(&'static str, String),
    #[error("refused for safety: {0}")]
    Unsafe(String),
    #[error("confirmation required: {0}")]
    ConfirmationRequired(String),
    #[error("invalid input: {0}")]
    Invalid(String),
    /// The user said no when Windows asked for administrator rights.
    #[error("you did not give administrator permission, so nothing was changed")]
    Declined,
    #[error("{name} did not allow this: {0}", name = crate::platform::NAME)]
    Denied(String),
    #[error("not found: {0}")]
    NotFound(String),
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Error::Db(_) => "database",
            Error::Io(_) => "io",
            Error::Json(_) => "format",
            Error::Network(_) => "network",
            Error::Unavailable(..) => "unavailable",
            Error::Unsafe(_) => "unsafe",
            Error::ConfirmationRequired(_) => "confirmation_required",
            Error::Invalid(_) => "invalid",
            Error::Denied(_) => "denied",
            Error::Declined => "declined",
            Error::NotFound(_) => "not_found",
        }
    }
}

impl serde::Serialize for Error {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Error", 2)?;
        st.serialize_field("code", self.code())?;
        st.serialize_field("message", &self.to_string())?;
        st.end()
    }
}

pub type Result<T> = std::result::Result<T, Error>;
