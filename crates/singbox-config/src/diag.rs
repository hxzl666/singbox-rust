use std::fmt;

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    SyntaxError,
    UnknownField,
    UnsupportedField,
    UnsupportedValue,
    MissingRequiredField,
    InvalidValue,
    Conflict,
    EngineUnsupported,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::SyntaxError => "syntax_error",
            ErrorCode::UnknownField => "unknown_field",
            ErrorCode::UnsupportedField => "unsupported_field",
            ErrorCode::UnsupportedValue => "unsupported_value",
            ErrorCode::MissingRequiredField => "missing_required_field",
            ErrorCode::InvalidValue => "invalid_value",
            ErrorCode::Conflict => "conflict",
            ErrorCode::EngineUnsupported => "engine_unsupported",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Diagnostic {
    pub path: String,
    pub code: ErrorCode,
    pub message: String,
}

impl Diagnostic {
    pub fn new(path: impl Into<String>, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[ERROR] {} at {}: {}",
            self.code, self.path, self.message
        )
    }
}

#[derive(Clone, Debug, Default)]
pub struct Diagnostics {
    errors: Vec<Diagnostic>,
}

impl Diagnostics {
    pub fn new() -> Self {
        Self { errors: Vec::new() }
    }

    pub fn push(&mut self, path: impl Into<String>, code: ErrorCode, message: impl Into<String>) {
        self.errors.push(Diagnostic::new(path, code, message));
    }

    pub fn is_empty(&self) -> bool {
        self.errors.is_empty()
    }

    pub fn into_vec(self) -> Vec<Diagnostic> {
        self.errors
    }

    pub fn extend(&mut self, more: impl IntoIterator<Item = Diagnostic>) {
        self.errors.extend(more);
    }
}
