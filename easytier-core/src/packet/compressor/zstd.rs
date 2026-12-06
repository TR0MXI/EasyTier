#[cfg(feature = "zstd")]
use std::cell::RefCell;

#[cfg(feature = "zstd")]
use anyhow::Context as _;
#[cfg(feature = "zstd")]
use zstd::bulk;

use super::CompressorAlgo;

#[cfg(feature = "zstd")]
pub(super) const AVAILABLE: bool = true;
#[cfg(not(feature = "zstd"))]
pub(super) const AVAILABLE: bool = false;

#[cfg(feature = "zstd")]
thread_local! {
    static CTX: RefCell<bulk::Compressor<'static>> = RefCell::new(bulk::Compressor::default());
    static DCTX: RefCell<bulk::Decompressor<'static>> = RefCell::new(bulk::Decompressor::default());
    static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[cfg(feature = "zstd")]
pub(super) fn compress(data: &[u8], compress_algo: CompressorAlgo) -> anyhow::Result<Vec<u8>> {
    CTX.with_borrow_mut(|ctx| {
        ctx.compress(data).with_context(|| {
            format!(
                "Failed to compress data with algorithm: {:?}",
                compress_algo
            )
        })
    })
}

#[cfg(feature = "zstd")]
pub(super) fn compress_to_scratch(
    data: &[u8],
    compress_algo: CompressorAlgo,
) -> anyhow::Result<usize> {
    let bound = zstd::zstd_safe::compress_bound(data.len());
    CTX.with_borrow_mut(|ctx| {
        SCRATCH.with_borrow_mut(|scratch| {
            scratch.clear();
            if scratch.capacity() < bound {
                scratch.reserve(bound - scratch.capacity());
            }
            ctx.compress_to_buffer(data, scratch).with_context(|| {
                format!(
                    "Failed to compress data with algorithm: {:?}",
                    compress_algo
                )
            })
        })
    })
}

#[cfg(feature = "zstd")]
pub(super) fn with_scratch<R>(f: impl FnOnce(&[u8]) -> R) -> R {
    SCRATCH.with_borrow(|scratch| f(scratch.as_slice()))
}

#[cfg(not(feature = "zstd"))]
pub(super) fn compress(_data: &[u8], compress_algo: CompressorAlgo) -> anyhow::Result<Vec<u8>> {
    unavailable(compress_algo)
}

#[cfg(not(feature = "zstd"))]
pub(super) fn compress_to_scratch(
    _data: &[u8],
    compress_algo: CompressorAlgo,
) -> anyhow::Result<usize> {
    Err(super::super::CompressionUnavailableError(compress_algo).into())
}

#[cfg(not(feature = "zstd"))]
pub(super) fn with_scratch<R>(f: impl FnOnce(&[u8]) -> R) -> R {
    f(&[])
}

#[cfg(feature = "zstd")]
pub(super) fn decompress_into(
    data: &[u8],
    compress_algo: CompressorAlgo,
    expected_len: usize,
    out: &mut [u8],
) -> anyhow::Result<usize> {
    let limit = super::decompressed_size_limit(data.len());
    anyhow::ensure!(
        expected_len <= limit,
        "Declared decompressed length {expected_len} exceeds limit {limit}"
    );
    DCTX.with_borrow_mut(|dctx| {
        dctx.decompress_to_buffer(data, out).with_context(|| {
            format!(
                "Failed to decompress data with algorithm: {:?}",
                compress_algo
            )
        })
    })
}

#[cfg(not(feature = "zstd"))]
pub(super) fn decompress_into(
    _data: &[u8],
    compress_algo: CompressorAlgo,
    _expected_len: usize,
    _out: &mut [u8],
) -> anyhow::Result<usize> {
    Err(super::super::CompressionUnavailableError(compress_algo).into())
}

#[cfg(feature = "zstd")]
pub(super) fn decompress(
    data: &[u8],
    compress_algo: CompressorAlgo,
    expected_len: Option<usize>,
) -> anyhow::Result<Vec<u8>> {
    DCTX.with_borrow_mut(|dctx| {
        let limit = super::decompressed_size_limit(data.len());
        if let Some(len) = expected_len {
            anyhow::ensure!(
                len <= limit,
                "Declared decompressed length {len} exceeds limit {limit}"
            );
            return Ok(dctx.decompress(data, len)?);
        }

        // 原始 RPC 载荷不含记录原始长度的节点首部。
        for capacity in [2, 4, 8, 16]
            .map(|factor| data.len().saturating_mul(factor))
            .into_iter()
            .chain([limit])
        {
            match dctx.decompress(data, capacity) {
                Ok(buf) => return Ok(buf),
                Err(error) if error.to_string().contains("buffer is too small") => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(anyhow::anyhow!(
            "Failed to decompress data after multiple attempts with algorithm: {:?}",
            compress_algo
        ))
    })
}

#[cfg(not(feature = "zstd"))]
pub(super) fn decompress(
    _data: &[u8],
    compress_algo: CompressorAlgo,
    _expected_len: Option<usize>,
) -> anyhow::Result<Vec<u8>> {
    unavailable(compress_algo)
}

#[cfg(not(feature = "zstd"))]
fn unavailable(compress_algo: CompressorAlgo) -> anyhow::Result<Vec<u8>> {
    Err(super::super::CompressionUnavailableError(compress_algo).into())
}
