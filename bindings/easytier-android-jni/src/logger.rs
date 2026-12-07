use std::sync::Once;

static LOGGER_INIT: Once = Once::new();

pub(crate) fn init() {
    LOGGER_INIT.call_once(|| {
        android_logger::init_once(
            android_logger::Config::default()
                .with_max_level(log::LevelFilter::Debug)
                .with_tag("EasyTier-JNI"),
        );
    });
}
