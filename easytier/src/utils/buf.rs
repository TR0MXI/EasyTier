use bytes::{BufMut, BytesMut};
use derive_more::{AsMut, AsRef, Deref, DerefMut, From, Into};
use std::mem::{MaybeUninit, take};

pub use easytier_core::tunnel::buf::BufList;

#[derive(Debug, Clone, Copy, Default, From, Into, PartialEq, Eq)]
pub struct BufMargins {
    pub header: usize,
    pub trailer: usize,
}

impl BufMargins {
    #[inline(always)]
    pub fn size(&self) -> usize {
        self.header.checked_add(self.trailer).unwrap()
    }
}

/// A reusable packet buffer pool.
///
/// Each chunk is surrounded by zero-initialized header and trailer bytes.
#[derive(Debug)]
pub struct BufPool {
    pool: BytesMut,
    pub min_capacity: usize,
}

impl BufPool {
    #[inline(always)]
    pub fn new(min_capacity: usize) -> Self {
        Self {
            pool: BytesMut::with_capacity(min_capacity),
            min_capacity,
        }
    }

    #[inline(always)]
    pub fn reserve(&mut self, additional: usize) {
        if self.pool.capacity() - self.pool.len() < additional {
            self.pool.reserve(additional.max(self.min_capacity));
        }
    }

    /// Returns the accumulated buffer.
    #[inline(always)]
    pub fn split(&mut self) -> BytesMut {
        self.pool.split()
    }

    #[inline]
    pub fn write(&mut self, chunk: &[u8], margins: BufMargins) {
        let len = margins.size().checked_add(chunk.len()).unwrap();
        self.reserve(len);
        self.pool.put_bytes(0, margins.header);
        self.pool.extend_from_slice(chunk);
        self.pool.put_bytes(0, margins.trailer);
    }

    /// Writes `chunk` with the requested margins and returns the resulting buffer.
    #[inline(always)]
    pub fn buf(&mut self, chunk: &[u8], margins: BufMargins) -> BytesMut {
        self.write(chunk, margins);
        self.pool.split()
    }

    #[inline(always)]
    pub fn writer(&mut self, capacity: usize, margins: BufMargins) -> BufPoolWriter<'_> {
        assert!(capacity >= margins.size());
        self.reserve(capacity);
        BufPoolWriter {
            pool: self,
            capacity,
            margins,
        }
    }
}

/// A writer into a [`BufPool`].
#[derive(Debug)]
pub struct BufPoolWriter<'t> {
    pool: &'t mut BufPool,
    capacity: usize,
    margins: BufMargins,
}

impl<'t> BufPoolWriter<'t> {
    #[inline(always)]
    pub fn reserve(&mut self, additional: usize) {
        let capacity = self.capacity.checked_add(additional).unwrap();
        self.pool.reserve(capacity);
        self.capacity = capacity;
    }

    /// Returns the accumulated buffer.
    #[inline(always)]
    pub fn split(&mut self) -> BytesMut {
        self.pool.split()
    }

    #[inline(always)]
    pub fn remaining(&self) -> usize {
        self.capacity.saturating_sub(self.margins.size())
    }

    #[inline(always)]
    pub fn as_slice(&mut self) -> &mut [MaybeUninit<u8>] {
        let remaining = self.remaining();
        if remaining == 0 {
            &mut []
        } else {
            &mut self.pool.pool.spare_capacity_mut()
                [self.margins.header..self.margins.header + remaining]
        }
    }

    /// Appends the written payload with zero-initialized margins.
    ///
    /// # Safety
    /// The first `written` bytes of the current [`Self::as_slice`] must be
    /// initialized. Call `reserve` before writing, since it can move the buffer.
    #[inline(always)]
    pub unsafe fn commit(&mut self, written: usize) {
        let len = self.margins.size().checked_add(written).unwrap();
        assert!(self.capacity >= len);
        self.capacity -= len;
        let spare = &mut self.pool.pool.spare_capacity_mut()[..len];
        spare[..self.margins.header].fill(MaybeUninit::new(0));
        spare[self.margins.header + written..].fill(MaybeUninit::new(0));
        // SAFETY: the caller initialized the payload and we initialized both margins.
        unsafe {
            self.pool.pool.advance_mut(len);
        }
    }
}

/// A lock-free object pool for fixed-capacity reusable scratch buffers.
#[derive(Debug)]
pub struct FixedBufPool<const SIZE: usize> {
    queue: crossbeam::queue::ArrayQueue<Vec<u8>>,
}

impl<const SIZE: usize> FixedBufPool<SIZE> {
    pub fn new(capacity: usize) -> Self {
        Self {
            queue: crossbeam::queue::ArrayQueue::new(capacity),
        }
    }

    pub fn acquire(&self) -> FixedBufGuard<'_, SIZE> {
        let buf = self.queue.pop().unwrap_or_else(|| vec![0u8; SIZE]);
        FixedBufGuard { pool: self, buf }
    }
}

#[derive(Debug, Deref, DerefMut, AsRef, AsMut)]
pub struct FixedBufGuard<'p, const SIZE: usize> {
    pool: &'p FixedBufPool<SIZE>,
    #[deref(forward)]
    #[deref_mut(forward)]
    #[as_ref([u8])]
    #[as_mut([u8])]
    buf: Vec<u8>,
}

impl<'p, const SIZE: usize> Drop for FixedBufGuard<'p, SIZE> {
    #[inline(always)]
    fn drop(&mut self) {
        let _ = self.pool.queue.push(take(&mut self.buf));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_buf_pool_write() {
        let mut pool = BufPool::new(1024);
        let margins = BufMargins {
            header: 4,
            trailer: 2,
        };
        let data = b"hello world";
        pool.write(data, margins);
        pool.write(&[], margins);
        let buf = pool.split();
        assert_eq!(buf.len(), 4 + data.len() + 2 + 6);
        assert_eq!(&buf[..4], &[0; 4]);
        assert_eq!(&buf[4..4 + data.len()], data);
        assert_eq!(&buf[4 + data.len()..], &[0; 8]);
    }

    #[test]
    fn test_buf_pool_writer() {
        let mut pool = BufPool::new(1024);
        let margins = BufMargins {
            header: 10,
            trailer: 6,
        };
        let mut writer = pool.writer(64, margins);
        let slice = writer.as_slice();
        assert_eq!(slice.len(), 64 - 10 - 6);
        let data = b"packet content";
        slice[..data.len()].write_copy_of_slice(data);
        // SAFETY: the first data.len() payload bytes were initialized above.
        unsafe { writer.commit(data.len()) };
        // SAFETY: an empty payload needs no initialization.
        unsafe { writer.commit(0) };
        let buf = writer.split();
        assert_eq!(buf.len(), 10 + data.len() + 6 + 16);
        assert_eq!(&buf[..10], &[0; 10]);
        assert_eq!(&buf[10..10 + data.len()], data);
        assert_eq!(&buf[10 + data.len()..], &[0; 22]);
    }

    #[test]
    fn test_fixed_buf_pool() {
        let pool = FixedBufPool::<2048>::new(2);

        // 1. Acquire and verify size
        let ptr1;
        {
            let mut buf1 = pool.acquire();
            assert_eq!(buf1.len(), 2048);
            buf1[0] = 42;
            ptr1 = buf1.as_ptr();
        }

        // 2. Re-acquire: should reuse the recycled buffer from the pool
        {
            let buf2 = pool.acquire();
            assert_eq!(buf2.len(), 2048);
            assert_eq!(buf2[0], 42); // Same underlying memory was recycled
            assert_eq!(buf2.as_ptr(), ptr1);
        }

        // 3. Exceed pool capacity
        let b1 = pool.acquire();
        let b2 = pool.acquire();
        let b3 = pool.acquire(); // exceeds capacity=2, allocates on demand
        assert_eq!(b1.len(), 2048);
        assert_eq!(b2.len(), 2048);
        assert_eq!(b3.len(), 2048);
    }
}
