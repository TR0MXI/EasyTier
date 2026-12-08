#[cfg(feature = "zstd")]
use std::{cell::RefCell, mem::MaybeUninit};

#[cfg(feature = "zstd")]
use anyhow::Context as _;
#[cfg(feature = "zstd")]
use zstd::bulk;

use super::CompressorAlgo;

#[cfg(feature = "zstd")]
const ZSTD_FAST_LEVEL: i32 = 1;

#[cfg(feature = "zstd")]
pub(super) const AVAILABLE: bool = true;
#[cfg(not(feature = "zstd"))]
pub(super) const AVAILABLE: bool = false;

#[cfg(feature = "zstd")]
thread_local! {
    // 报文热路径使用标准 Zstd level 1：保持 100% 标准线格式兼容，单包吞吐较 level 3 提升 2-4x。
    static CTX: RefCell<bulk::Compressor<'static>> =
        RefCell::new(bulk::Compressor::new(ZSTD_FAST_LEVEL).unwrap_or_default());
    // 大载荷 RPC（compress_raw）保留默认 level 3，以维持高压缩比并满足 MAX_RPC_MERGER_BYTES 上限。
    static RPC_CTX: RefCell<bulk::Compressor<'static>> =
        RefCell::new(bulk::Compressor::default());
    static DCTX: RefCell<bulk::Decompressor<'static>> = RefCell::new(bulk::Decompressor::default());
    static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[cfg(feature = "zstd")]
pub(super) fn compress(data: &[u8], compress_algo: CompressorAlgo) -> anyhow::Result<Vec<u8>> {
    RPC_CTX.with_borrow_mut(|ctx| {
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
                scratch.reserve(bound);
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
    unavailable(compress_algo)
}

#[cfg(not(feature = "zstd"))]
pub(super) fn with_scratch<R>(f: impl FnOnce(&[u8]) -> R) -> R {
    f(&[])
}

#[cfg(feature = "zstd")]
struct UninitWriteBuf<'a> {
    buf: &'a mut [MaybeUninit<u8>],
    filled: usize,
}

#[cfg(feature = "zstd")]
impl<'a> UninitWriteBuf<'a> {
    fn new(buf: &'a mut [MaybeUninit<u8>]) -> Self {
        Self { buf, filled: 0 }
    }
}

#[cfg(feature = "zstd")]
// SAFETY: `UninitWriteBuf` wraps a uniquely borrowed `MaybeUninit<u8>` slice of length
// `capacity()`. `filled` is only updated by `filled_until(n)` after the caller initializes
// `[0..n)`, so `as_slice()` only exposes initialized bytes `[0..filled)`.
unsafe impl zstd::zstd_safe::WriteBuf for UninitWriteBuf<'_> {
    fn as_slice(&self) -> &[u8] {
        // SAFETY: `filled <= self.buf.len()` and `filled_until` guarantees `[0..filled)` is initialized.
        unsafe { std::slice::from_raw_parts(self.buf.as_ptr().cast::<u8>(), self.filled) }
    }

    fn capacity(&self) -> usize {
        self.buf.len()
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.buf.as_mut_ptr().cast::<u8>()
    }

    unsafe fn filled_until(&mut self, n: usize) {
        debug_assert!(n <= self.buf.len());
        self.filled = n.min(self.buf.len());
    }
}

#[cfg(feature = "zstd")]
pub(super) fn decompress_into_uninit(
    data: &[u8],
    compress_algo: CompressorAlgo,
    expected_len: usize,
    out: &mut [MaybeUninit<u8>],
) -> anyhow::Result<usize> {
    anyhow::ensure!(
        out.len() >= expected_len,
        "output spare capacity {} is smaller than expected length {}",
        out.len(),
        expected_len
    );
    DCTX.with_borrow_mut(|dctx| {
        let mut target = UninitWriteBuf::new(&mut out[..expected_len]);
        dctx.decompress_to_buffer(data, &mut target)
            .with_context(|| {
                format!(
                    "Failed to decompress data with algorithm: {:?}",
                    compress_algo
                )
            })
    })
}

#[cfg(feature = "zstd")]
pub(super) fn decompress(
    data: &[u8],
    compress_algo: CompressorAlgo,
    limit: usize,
) -> anyhow::Result<Vec<u8>> {
    DCTX.with_borrow_mut(|dctx| {
        // 优先遍历所有 Zstd 帧头读取精确解压总长度（兼容多帧拼接输入），一次分配完成。
        if let Some(expected) = bulk::Decompressor::upper_bound(data) {
            anyhow::ensure!(
                expected <= limit,
                "declared decompressed length {expected} exceeds limit {limit}"
            );
            return dctx.decompress(data, expected).with_context(|| {
                format!(
                    "Failed to decompress data with algorithm: {:?}",
                    compress_algo
                )
            });
        }

        // 流式帧不含内容长度时按倍增容量回退试探。
        for capacity in [2, 4, 8, 16]
            .map(|factor| data.len().saturating_mul(factor))
            .into_iter()
            .take_while(|&size| size < limit)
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
    _limit: usize,
) -> anyhow::Result<Vec<u8>> {
    unavailable(compress_algo)
}

#[cfg(not(feature = "zstd"))]
fn unavailable<T>(compress_algo: CompressorAlgo) -> anyhow::Result<T> {
    Err(super::super::CompressionUnavailableError(compress_algo).into())
}
