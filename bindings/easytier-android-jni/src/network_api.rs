use std::{ffi::CStr, ptr};

use easytier::proto::api::manage::{NetworkInstanceRunningInfo, NetworkInstanceRunningInfoMap};
use easytier_ffi::{
    KeyValuePair, collect_network_infos, delete_network_instance, free_string, list_instance,
    parse_config, retain_network_instance, run_network_instance, set_tun_fd,
};
use jni::JNIEnv;
use jni::objects::{JClass, JObjectArray, JString};
use jni::sys::{jint, jstring};

use crate::{
    error::{check_ffi_status, get_last_error, throw_exception},
    strings::jstring_to_cstring,
};

pub(crate) fn set_tun_fd_jni(
    mut env: JNIEnv,
    _class: JClass,
    inst_name: JString,
    fd: jint,
) -> jint {
    let inst_name_cstr = match jstring_to_cstring(&mut env, &inst_name) {
        Ok(cstr) => cstr,
        Err(e) => {
            throw_exception(&mut env, &format!("Invalid instance name: {}", e));
            return -1;
        }
    };
    check_ffi_status(&mut env, unsafe { set_tun_fd(inst_name_cstr.as_ptr(), fd) })
}

pub(crate) fn parse_config_jni(mut env: JNIEnv, _class: JClass, config: JString) -> jint {
    let config_cstr = match jstring_to_cstring(&mut env, &config) {
        Ok(cstr) => cstr,
        Err(e) => {
            throw_exception(&mut env, &format!("Invalid config string: {}", e));
            return -1;
        }
    };
    check_ffi_status(&mut env, unsafe { parse_config(config_cstr.as_ptr()) })
}

pub(crate) fn run_network_instance_jni(mut env: JNIEnv, _class: JClass, config: JString) -> jint {
    let config_cstr = match jstring_to_cstring(&mut env, &config) {
        Ok(cstr) => cstr,
        Err(e) => {
            throw_exception(&mut env, &format!("Invalid config string: {}", e));
            return -1;
        }
    };
    check_ffi_status(&mut env, unsafe {
        run_network_instance(config_cstr.as_ptr())
    })
}

pub(crate) fn delete_network_instance_jni(
    mut env: JNIEnv,
    _class: JClass,
    instance_name: JString,
) -> jint {
    let instance_name = match jstring_to_cstring(&mut env, &instance_name) {
        Ok(name) => name,
        Err(error) => {
            throw_exception(&mut env, &format!("Invalid instance name: {error}"));
            return -1;
        }
    };
    let instance_names = [instance_name.as_ptr()];
    check_ffi_status(&mut env, unsafe {
        delete_network_instance(instance_names.as_ptr(), instance_names.len())
    })
}

pub(crate) fn retain_network_instance_jni(
    mut env: JNIEnv,
    _class: JClass,
    instance_names: JObjectArray,
) -> jint {
    if instance_names.is_null() {
        return check_ffi_status(&mut env, unsafe { retain_network_instance(ptr::null(), 0) });
    }

    let array_length = match env.get_array_length(&instance_names) {
        Ok(len) => len as usize,
        Err(e) => {
            throw_exception(&mut env, &format!("Failed to get array length: {:?}", e));
            return -1;
        }
    };

    if array_length == 0 {
        return check_ffi_status(&mut env, unsafe { retain_network_instance(ptr::null(), 0) });
    }

    let mut c_strings = Vec::with_capacity(array_length);
    let mut c_string_ptrs = Vec::with_capacity(array_length);

    for i in 0..array_length {
        let java_string = match env.get_object_array_element(&instance_names, i as i32) {
            Ok(obj) => obj,
            Err(e) => {
                throw_exception(
                    &mut env,
                    &format!("Failed to get array element {}: {:?}", i, e),
                );
                return -1;
            }
        };

        if java_string.is_null() {
            throw_exception(
                &mut env,
                &format!("Invalid instance name at index {}: null", i),
            );
            return -1;
        }

        let jstring = JString::from(java_string);
        let c_string = match jstring_to_cstring(&mut env, &jstring) {
            Ok(cstr) => cstr,
            Err(e) => {
                throw_exception(
                    &mut env,
                    &format!("Invalid instance name at index {}: {}", i, e),
                );
                return -1;
            }
        };

        c_string_ptrs.push(c_string.as_ptr());
        c_strings.push(c_string);
    }

    check_ffi_status(&mut env, unsafe {
        retain_network_instance(c_string_ptrs.as_ptr(), c_string_ptrs.len())
    })
}

fn collect_kv_pairs(
    env: &mut JNIEnv,
    max_length: jint,
    fetch: unsafe extern "C" fn(*mut KeyValuePair, usize) -> std::ffi::c_int,
) -> Option<Vec<(String, String)>> {
    let max_length = max_length.max(0) as usize;
    let mut infos = vec![
        KeyValuePair {
            key: ptr::null(),
            value: ptr::null(),
        };
        max_length
    ];

    unsafe {
        let count = fetch(infos.as_mut_ptr(), max_length);
        if count < 0 {
            if let Some(error) = get_last_error() {
                throw_exception(env, &error);
            }
            return None;
        }

        let mut pairs = Vec::with_capacity(count as usize);
        for info in infos.iter().take(count as usize) {
            if info.key.is_null() || info.value.is_null() {
                break;
            }
            let key = CStr::from_ptr(info.key).to_string_lossy().into_owned();
            let val = CStr::from_ptr(info.value).to_string_lossy().into_owned();
            free_string(info.key);
            free_string(info.value);
            pairs.push((key, val));
        }
        Some(pairs)
    }
}

fn into_jstring(env: &mut JNIEnv, value: &str, err_msg: &str) -> jstring {
    match env.new_string(value) {
        Ok(jstr) => jstr.into_raw(),
        Err(_) => {
            throw_exception(env, err_msg);
            ptr::null_mut()
        }
    }
}

pub(crate) fn collect_network_infos_jni(
    mut env: JNIEnv,
    _class: JClass,
    max_length: jint,
) -> jstring {
    let Some(pairs) = collect_kv_pairs(&mut env, max_length, collect_network_infos) else {
        return ptr::null_mut();
    };
    let mut ret = NetworkInstanceRunningInfoMap::default();
    for (key, val) in pairs {
        match serde_json::from_str::<NetworkInstanceRunningInfo>(&val) {
            Ok(value) => {
                ret.map.insert(key, value);
            }
            Err(_) => throw_exception(&mut env, "Failed to parse JSON"),
        }
    }
    let json_str = serde_json::to_string(&ret).unwrap_or_else(|_| "{}".to_string());
    into_jstring(&mut env, &json_str, "Failed to create JSON string")
}

pub(crate) fn list_instances_jni(mut env: JNIEnv, _class: JClass, max_length: jint) -> jstring {
    let Some(pairs) = collect_kv_pairs(&mut env, max_length, list_instance) else {
        return ptr::null_mut();
    };
    let ret: serde_json::Map<String, serde_json::Value> = pairs
        .into_iter()
        .map(|(k, v)| (k, serde_json::Value::String(v)))
        .collect();
    let json_str = serde_json::Value::Object(ret).to_string();
    into_jstring(
        &mut env,
        &json_str,
        "Failed to create instance list JSON string",
    )
}
