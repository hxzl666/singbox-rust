use crate::cursor::ObjectCursor;
use crate::diag::{Diagnostics, ErrorCode};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRuntimeConfig {
    pub disabled: bool,
    pub level: String,
    pub output: String,
    pub timestamp: bool,
}

impl Default for LogRuntimeConfig {
    fn default() -> Self {
        Self {
            disabled: false,
            level: "info".to_owned(),
            output: String::new(),
            timestamp: true,
        }
    }
}

pub fn parse_log(mut cur: ObjectCursor<'_>, diags: &mut Diagnostics) -> LogRuntimeConfig {
    let disabled = cur.opt_bool("disabled", diags).unwrap_or(false);
    let raw_level = cur
        .opt_str("level", diags)
        .unwrap_or_else(|| "info".to_owned());
    let output = cur.opt_str("output", diags).unwrap_or_default();
    let timestamp = cur.opt_bool("timestamp", diags).unwrap_or(true);
    cur.finish(diags);

    let mapped_level = if disabled {
        "silent".to_owned()
    } else {
        match raw_level.to_ascii_lowercase().as_str() {
            "trace" | "debug" => "debug".to_owned(),
            "info" => "info".to_owned(),
            "warn" | "warning" => "warning".to_owned(),
            "error" | "fatal" | "panic" => "error".to_owned(),
            other => {
                diags.push(
                    "$.log.level",
                    ErrorCode::InvalidValue,
                    format!(
                        "invalid log level \"{other}\"; supported: trace, debug, info, warn, error, fatal, panic"
                    ),
                );
                "info".to_owned()
            }
        }
    };

    LogRuntimeConfig {
        disabled,
        level: mapped_level,
        output,
        timestamp,
    }
}
