#[cfg(feature = "lzo")]
use anyhow::Context as _;

use super::CompressorAlgo;

#[cfg(feature = "lzo")]
pub(super) fn compress(data: &[u8], compress_algo: CompressorAlgo) -> anyhow::Result<Vec<u8>> {
    thread_local! {
        static DICT: std::cell::RefCell<lzokay_native::Dict> =
            std::cell::RefCell::new(lzokay_native::Dict::new());
    }
    DICT.with_borrow_mut(|dict| lzokay_native::compress_with_dict(data, dict))
        .with_context(|| {
            format!(
                "Failed to compress data with algorithm: {:?}",
                compress_algo
            )
        })
}

#[cfg(not(feature = "lzo"))]
pub(super) fn compress(_data: &[u8], compress_algo: CompressorAlgo) -> anyhow::Result<Vec<u8>> {
    Err(super::super::CompressionUnavailableError(compress_algo).into())
}

#[cfg(feature = "lzo")]
pub(super) fn decompress(
    data: &[u8],
    compress_algo: CompressorAlgo,
    expected_len: Option<usize>,
) -> anyhow::Result<Vec<u8>> {
    let limit = super::decompressed_size_limit(data.len());
    let max_size = if let Some(len) = expected_len {
        anyhow::ensure!(
            len <= limit,
            "Declared decompressed length {len} exceeds limit {limit}"
        );
        len
    } else {
        limit
    };
    lzokay_native::decompress_all_bounded(data, max_size).with_context(|| {
        format!(
            "Failed to decompress data with algorithm: {:?}",
            compress_algo
        )
    })
}

#[cfg(not(feature = "lzo"))]
pub(super) fn decompress(
    _data: &[u8],
    compress_algo: CompressorAlgo,
    _expected_len: Option<usize>,
) -> anyhow::Result<Vec<u8>> {
    Err(super::super::CompressionUnavailableError(compress_algo).into())
}
