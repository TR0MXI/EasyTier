use wasm_bindgen::prelude::*;

use easytier_core::config::{
    api_input::{NetworkConfig, merge_network_config_toml},
    toml::{ConfigLoader, TomlConfig},
};

fn js_error(error: impl std::fmt::Debug) -> JsValue {
    JsValue::from_str(&format!("{error:?}"))
}

/// 将管理表单 JSON 生成 TOML。
#[wasm_bindgen]
pub fn generate_config(config_json: &str) -> Result<String, JsValue> {
    let config: NetworkConfig = serde_json::from_str(config_json).map_err(js_error)?;
    TomlConfig::try_from(&config)
        .map(|config| config.dump())
        .map_err(js_error)
}

/// 将表单字段合并进现有的 TOML。
#[wasm_bindgen]
pub fn merge_config(original_toml: &str, config_json: &str) -> Result<String, JsValue> {
    let config: NetworkConfig = serde_json::from_str(config_json).map_err(js_error)?;
    merge_network_config_toml(original_toml, &config).map_err(js_error)
}

/// 将 TOML 转成管理表单 JSON。
#[wasm_bindgen]
pub fn parse_config(toml_config: &str) -> Result<String, JsValue> {
    let config = TomlConfig::new_from_str(toml_config)
        .map(NetworkConfig::from)
        .map_err(js_error)?;
    serde_json::to_string(&config).map_err(js_error)
}
