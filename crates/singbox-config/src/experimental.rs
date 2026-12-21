use serde_json::{Map, Value};

use crate::cursor::ObjectCursor;
use crate::diag::{Diagnostics, ErrorCode};

#[derive(Clone, Debug, Default)]
pub struct ExperimentalTranslation {
    pub external_controller: Option<String>,
    pub external_ui: Option<String>,
    pub external_ui_name: Option<String>,
    pub secret: Option<String>,
    pub default_mode: Option<String>,
    pub cors_allow_origins: Option<Vec<String>>,
    pub cors_allow_private_network: Option<bool>,
    pub store_selected: bool,
    pub store_fake_ip: bool,
}

pub fn parse_experimental(
    mut cur: ObjectCursor<'_>,
    diags: &mut Diagnostics,
) -> ExperimentalTranslation {
    let mut out = ExperimentalTranslation::default();

    cur.reject_unsupported(
        "v2ray_api",
        "experimental.v2ray_api is not supported in v0.1 MVP",
        diags,
    );

    if let Some(mut api) = cur.opt_object("clash_api", diags) {
        out.external_controller = api.opt_str("external_controller", diags);
        out.external_ui = api.opt_str("external_ui", diags);
        out.external_ui_name = api.opt_str("external_ui_name", diags);
        out.secret = api.opt_str("secret", diags);

        if let Some(mode) = api.opt_str("default_mode", diags) {
            match mode.to_ascii_lowercase().as_str() {
                "rule" | "global" | "direct" => {
                    out.default_mode = Some(mode.to_ascii_lowercase());
                }
                _ => {
                    diags.push(
                        api.child_path("default_mode"),
                        ErrorCode::InvalidValue,
                        format!(
                            "invalid clash_api.default_mode \"{mode}\"; supported: rule, global, direct"
                        ),
                    );
                }
            }
        }

        out.cors_allow_origins = api.opt_listable_str("access_control_allow_origin", diags);
        out.cors_allow_private_network =
            api.opt_bool("access_control_allow_private_network", diags);

        api.reject_unsupported(
            "external_ui_download_url",
            "remote external UI download is disabled for security in Concord",
            diags,
        );
        api.reject_unsupported(
            "external_ui_download_detour",
            "remote external UI download is disabled for security in Concord",
            diags,
        );
        // Legacy sing-box fields that moved to cache_file:
        api.reject_unsupported(
            "cache_file",
            "clash_api.cache_file is deprecated; use experimental.cache_file instead",
            diags,
        );
        api.reject_unsupported(
            "cache_id",
            "clash_api.cache_id is not supported in v0.1 MVP",
            diags,
        );
        api.reject_unsupported(
            "store_mode",
            "clash_api.store_mode is not supported in v0.1 MVP",
            diags,
        );
        api.reject_unsupported(
            "store_selected",
            "clash_api.store_selected is deprecated; use experimental.cache_file.enabled",
            diags,
        );
        api.reject_unsupported(
            "store_fakeip",
            "clash_api.store_fakeip is deprecated; use experimental.cache_file.store_fakeip",
            diags,
        );

        api.finish(diags);
    }

    if let Some(mut cache) = cur.opt_object("cache_file", diags) {
        let enabled = cache.opt_bool("enabled", diags).unwrap_or(false);
        let store_fakeip = cache.opt_bool("store_fakeip", diags).unwrap_or(false);
        if let Some(path) = cache.opt_str("path", diags)
            && !path.is_empty()
        {
            diags.push(
                cache.child_path("path"),
                ErrorCode::UnsupportedField,
                "custom cache_file.path is not supported; Concord stores cache under the -D working directory",
            );
        }
        cache.reject_if_true(
            "store_rdrc",
            ErrorCode::UnsupportedValue,
            "cache_file.store_rdrc is not supported in v0.1 MVP",
            diags,
        );
        cache.reject_unsupported(
            "cache_id",
            "cache_file.cache_id is not supported in v0.1 MVP",
            diags,
        );
        cache.reject_unsupported(
            "rdrc_timeout",
            "cache_file.rdrc_timeout is not supported in v0.1 MVP",
            diags,
        );
        cache.finish(diags);

        out.store_selected = enabled;
        out.store_fake_ip = enabled && store_fakeip;
    }

    cur.finish(diags);
    out
}

pub fn apply_experimental(
    exp: &ExperimentalTranslation,
    general: &mut Map<String, Value>,
    profile: &mut Map<String, Value>,
) {
    if let Some(ctrl) = &exp.external_controller {
        general.insert("external-controller".into(), Value::String(ctrl.clone()));
    }
    if let Some(ui) = &exp.external_ui {
        general.insert("external-ui".into(), Value::String(ui.clone()));
    }
    if let Some(name) = &exp.external_ui_name {
        general.insert("external-ui-name".into(), Value::String(name.clone()));
    }
    if let Some(secret) = &exp.secret {
        general.insert("secret".into(), Value::String(secret.clone()));
    }
    if let Some(mode) = &exp.default_mode {
        general.insert("mode".into(), Value::String(mode.clone()));
    }
    if exp.cors_allow_origins.is_some() || exp.cors_allow_private_network.is_some() {
        let mut cors = Map::new();
        if let Some(origins) = &exp.cors_allow_origins {
            cors.insert(
                "allow-origins".into(),
                Value::Array(origins.iter().cloned().map(Value::String).collect()),
            );
        }
        if let Some(allow_priv) = exp.cors_allow_private_network {
            cors.insert("allow-private-network".into(), Value::Bool(allow_priv));
        }
        general.insert("external-controller-cors".into(), Value::Object(cors));
    }

    profile.insert("store-selected".into(), Value::Bool(exp.store_selected));
    profile.insert("store-fake-ip".into(), Value::Bool(exp.store_fake_ip));
}
