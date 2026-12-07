use std::{ptr, sync::Mutex};

use jni::JNIEnv;
use jni::objects::JClass;
use jni::sys::{jint, jstring};

static JNI_CALLBACK_ERROR: Mutex<Option<String>> = Mutex::new(None);

pub(crate) fn set_callback_error(error: String) {
    log::error!("{}", error);
    if let Ok(mut guard) = JNI_CALLBACK_ERROR.lock() {
        *guard = Some(error);
    }
}

pub(crate) fn clear_callback_error() {
    if let Ok(mut guard) = JNI_CALLBACK_ERROR.lock() {
        *guard = None;
    }
}

fn take_callback_error() -> Option<String> {
    JNI_CALLBACK_ERROR
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
}

pub(crate) fn get_last_error() -> Option<String> {
    match (easytier_ffi::last_error_message(), take_callback_error()) {
        (Some(ffi_error), Some(callback_error)) => Some(format!(
            "{}; config server callback error: {}",
            ffi_error, callback_error
        )),
        (Some(ffi_error), None) => Some(ffi_error),
        (None, Some(callback_error)) => Some(callback_error),
        (None, None) => None,
    }
}

pub(crate) fn throw_exception(env: &mut JNIEnv, message: &str) {
    let _ = env.throw_new("java/lang/RuntimeException", message);
}

pub(crate) fn check_ffi_status(env: &mut JNIEnv, result: jint) -> jint {
    if result != 0
        && let Some(error) = get_last_error()
    {
        throw_exception(env, &error);
    }
    result
}

pub(crate) fn get_last_error_jni(env: JNIEnv, _class: JClass) -> jstring {
    match get_last_error() {
        Some(error) => match env.new_string(&error) {
            Ok(jstr) => jstr.into_raw(),
            Err(_) => ptr::null_mut(),
        },
        None => ptr::null_mut(),
    }
}
