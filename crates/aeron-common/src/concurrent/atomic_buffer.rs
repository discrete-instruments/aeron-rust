use std::sync::atomic::{fence, AtomicU8, Ordering};

use agrona::buffer::{
    AtomicBuffer as AgronaAtomicBuffer, ByteOrder, DirectBuffer, MutableDirectBuffer, UnsafeBuffer,
};

/// Non-owning view over a contiguous memory buffer (heap, stack, or shared memory `mmap`),
/// backed directly by [`agrona::buffer::UnsafeBuffer`].
#[derive(Debug, Clone, Copy)]
pub struct AtomicBuffer {
    inner: UnsafeBuffer,
}

unsafe impl Send for AtomicBuffer {}
unsafe impl Sync for AtomicBuffer {}

impl AtomicBuffer {
    #[inline]
    pub const fn empty() -> Self {
        Self {
            inner: UnsafeBuffer::empty(),
        }
    }

    #[inline]
    pub const fn from_unsafe_buffer(inner: UnsafeBuffer) -> Self {
        Self { inner }
    }

    #[inline]
    pub const fn as_unsafe_buffer(&self) -> UnsafeBuffer {
        self.inner
    }

    #[inline]
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    pub fn from_raw(ptr: *mut u8, len: usize) -> Self {
        if ptr.is_null() || len == 0 {
            Self::empty()
        } else {
            Self {
                inner: unsafe { UnsafeBuffer::from_raw_parts(ptr, len) },
            }
        }
    }

    /// Create a view over an immutable byte slice (caller must only invoke read operations).
    #[inline]
    pub fn from_slice(slice: &[u8]) -> Self {
        if slice.is_empty() {
            Self::empty()
        } else {
            Self {
                inner: unsafe { UnsafeBuffer::from_raw_parts(slice.as_ptr() as *mut u8, slice.len()) },
            }
        }
    }

    /// Create a view over a mutable byte slice.
    #[inline]
    pub fn from_mut_slice(slice: &mut [u8]) -> Self {
        if slice.is_empty() {
            Self::empty()
        } else {
            Self {
                inner: unsafe { UnsafeBuffer::from_raw_parts(slice.as_mut_ptr(), slice.len()) },
            }
        }
    }

    #[inline]
    pub fn as_ptr(&self) -> *mut u8 {
        self.inner.raw_ptr()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.inner.capacity()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.capacity() == 0
    }

    #[cold]
    #[inline(never)]
    fn oob_panic(offset: usize, size: usize, len: usize) -> ! {
        panic!("buffer out of bounds: offset={offset} size={size} len={len}");
    }

    #[cold]
    #[inline(never)]
    fn overflow_panic() -> ! {
        panic!("buffer offset overflow");
    }

    #[inline]
    pub fn bounds_check(&self, offset: usize, size: usize) {
        let Some(end) = offset.checked_add(size) else {
            Self::overflow_panic();
        };
        let len = self.len();
        if end > len {
            Self::oob_panic(offset, size, len);
        }
    }

    #[inline]
    pub fn sub_buffer(&self, offset: usize, len: usize) -> Self {
        self.bounds_check(offset, len);
        Self {
            inner: self.inner.slice(offset, len),
        }
    }

    /// # Safety
    /// Caller must ensure no concurrent mutable access overlaps `[offset..offset+len]`.
    #[inline]
    pub unsafe fn as_slice(&self, offset: usize, len: usize) -> &[u8] {
        self.bounds_check(offset, len);
        std::slice::from_raw_parts(self.inner.as_ptr().add(offset), len)
    }

    /// # Safety
    /// Caller must ensure exclusive access to `[offset..offset+len]`.
    #[inline]
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn as_mut_slice(&self, offset: usize, len: usize) -> &mut [u8] {
        self.bounds_check(offset, len);
        std::slice::from_raw_parts_mut(self.inner.raw_ptr().add(offset), len)
    }

    #[inline]
    pub fn set_memory(&self, offset: usize, len: usize, value: u8) {
        self.inner.set_memory_relaxed(offset, len, value);
    }

    #[inline]
    pub fn set_memory_relaxed(&self, offset: usize, len: usize, value: u8) {
        self.inner.set_memory_relaxed(offset, len, value);
    }

    #[inline]
    pub fn put_bytes(&self, offset: usize, src: &[u8]) {
        self.inner.put_bytes_relaxed(offset, src);
    }

    #[inline]
    pub fn put_bytes_relaxed(&self, offset: usize, src: &[u8]) {
        self.inner.put_bytes_relaxed(offset, src);
    }

    #[inline]
    pub fn put_bytes_from(&self, offset: usize, src: &AtomicBuffer, src_offset: usize, len: usize) {
        self.inner
            .put_buffer_relaxed(offset, &src.inner, src_offset, len);
    }

    #[inline]
    pub fn put_buffer_relaxed(
        &self,
        offset: usize,
        src: &AtomicBuffer,
        src_offset: usize,
        len: usize,
    ) {
        self.inner
            .put_buffer_relaxed(offset, &src.inner, src_offset, len);
    }

    #[inline]
    pub fn get_bytes(&self, offset: usize, dst: &mut [u8]) {
        self.inner.get_bytes_relaxed(offset, dst);
    }

    #[inline]
    pub fn get_bytes_relaxed(&self, offset: usize, dst: &mut [u8]) {
        self.inner.get_bytes_relaxed(offset, dst);
    }

    #[inline]
    pub fn get_byte(&self, offset: usize) -> u8 {
        self.inner.get_u8(offset)
    }

    #[inline]
    pub fn put_byte(&self, offset: usize, value: u8) {
        let mut inner = self.inner;
        inner.put_u8(offset, value);
    }

    #[inline]
    pub fn get_byte_volatile(&self, offset: usize) -> u8 {
        self.inner.get_u8_volatile(offset)
    }

    #[inline]
    pub fn put_byte_release(&self, offset: usize, value: u8) {
        self.bounds_check(offset, 1);
        unsafe {
            (*(self.inner.as_ptr().add(offset) as *const AtomicU8))
                .store(value, Ordering::Release);
        }
    }

    #[inline]
    pub fn get_short(&self, offset: usize) -> i16 {
        self.inner.get_i16_order(offset, ByteOrder::LittleEndian)
    }

    #[inline]
    pub fn put_short(&self, offset: usize, value: i16) {
        let mut inner = self.inner;
        inner.put_i16_order(offset, value, ByteOrder::LittleEndian);
    }

    #[inline]
    pub fn get_u16(&self, offset: usize) -> u16 {
        self.get_short(offset) as u16
    }

    #[inline]
    pub fn put_u16(&self, offset: usize, value: u16) {
        self.put_short(offset, value as i16);
    }

    #[inline]
    pub fn get_short_be(&self, offset: usize) -> i16 {
        self.inner.get_i16_order(offset, ByteOrder::BigEndian)
    }

    #[inline]
    pub fn put_short_be(&self, offset: usize, value: i16) {
        let mut inner = self.inner;
        inner.put_i16_order(offset, value, ByteOrder::BigEndian);
    }

    #[inline]
    pub fn get_int(&self, offset: usize) -> i32 {
        self.inner.get_i32_order(offset, ByteOrder::LittleEndian)
    }

    #[inline]
    pub fn put_int(&self, offset: usize, value: i32) {
        let mut inner = self.inner;
        inner.put_i32_order(offset, value, ByteOrder::LittleEndian);
    }

    #[inline]
    pub fn get_long(&self, offset: usize) -> i64 {
        self.inner.get_i64_order(offset, ByteOrder::LittleEndian)
    }

    #[inline]
    pub fn put_long(&self, offset: usize, value: i64) {
        let mut inner = self.inner;
        inner.put_i64_order(offset, value, ByteOrder::LittleEndian);
    }

    #[inline]
    pub fn get_int_relaxed(&self, offset: usize) -> i32 {
        self.inner.get_i32_opaque_le(offset)
    }

    #[inline]
    pub fn put_int_relaxed(&self, offset: usize, value: i32) {
        self.inner.put_i32_opaque_le(offset, value);
    }

    #[inline]
    pub fn get_int_acquire(&self, offset: usize) -> i32 {
        self.inner.get_i32_acquire_le(offset)
    }

    #[inline]
    pub fn get_int_volatile(&self, offset: usize) -> i32 {
        i32::from_le(self.inner.get_i32_volatile(offset))
    }

    #[inline]
    pub fn put_int_release(&self, offset: usize, value: i32) {
        self.inner.put_i32_release_le(offset, value);
    }

    #[inline]
    pub fn put_int_ordered(&self, offset: usize, value: i32) {
        self.put_int_release(offset, value);
    }

    #[inline]
    pub fn cas_int(&self, offset: usize, expected: i32, updated: i32) -> bool {
        self.inner
            .compare_and_set_i32(offset, expected.to_le(), updated.to_le())
    }

    #[inline]
    pub fn get_and_add_int(&self, offset: usize, delta: i32) -> i32 {
        #[cfg(target_endian = "little")]
        {
            self.inner.get_and_add_i32(offset, delta)
        }
        #[cfg(not(target_endian = "little"))]
        {
            let mut cur = i32::from_le(self.inner.get_i32_volatile(offset));
            loop {
                let next = cur.wrapping_add(delta);
                let prev = self
                    .inner
                    .compare_and_exchange_i32(offset, cur.to_le(), next.to_le());
                if prev == cur.to_le() {
                    return cur;
                }
                cur = i32::from_le(prev);
            }
        }
    }

    #[inline]
    pub fn get_and_add_int_release(&self, offset: usize, delta: i32) -> i32 {
        #[cfg(target_endian = "little")]
        {
            self.inner.add_i32_release(offset, delta)
        }
        #[cfg(not(target_endian = "little"))]
        {
            self.get_and_add_int(offset, delta)
        }
    }

    #[inline]
    pub fn get_long_relaxed(&self, offset: usize) -> i64 {
        self.inner.get_i64_opaque_le(offset)
    }

    #[inline]
    pub fn put_long_relaxed(&self, offset: usize, value: i64) {
        self.inner.put_i64_opaque_le(offset, value);
    }

    #[inline]
    pub fn get_long_acquire(&self, offset: usize) -> i64 {
        self.inner.get_i64_acquire_le(offset)
    }

    #[inline]
    pub fn get_long_volatile(&self, offset: usize) -> i64 {
        i64::from_le(self.inner.get_i64_volatile(offset))
    }

    #[inline]
    pub fn put_long_release(&self, offset: usize, value: i64) {
        self.inner.put_i64_release_le(offset, value);
    }

    #[inline]
    pub fn cas_long(&self, offset: usize, expected: i64, updated: i64) -> bool {
        self.inner
            .compare_and_set_i64(offset, expected.to_le(), updated.to_le())
    }

    #[inline]
    pub fn get_and_add_long(&self, offset: usize, delta: i64) -> i64 {
        #[cfg(target_endian = "little")]
        {
            self.inner.get_and_add_i64(offset, delta)
        }
        #[cfg(not(target_endian = "little"))]
        {
            let mut cur = i64::from_le(self.inner.get_i64_volatile(offset));
            loop {
                let next = cur.wrapping_add(delta);
                let prev = self
                    .inner
                    .compare_and_exchange_i64(offset, cur.to_le(), next.to_le());
                if prev == cur.to_le() {
                    return cur;
                }
                cur = i64::from_le(prev);
            }
        }
    }

    #[inline]
    pub fn get_and_add_long_release(&self, offset: usize, delta: i64) -> i64 {
        #[cfg(target_endian = "little")]
        {
            self.inner.add_i64_release(offset, delta)
        }
        #[cfg(not(target_endian = "little"))]
        {
            self.get_and_add_long(offset, delta)
        }
    }

    #[inline]
    pub fn get_and_set_long(&self, offset: usize, value: i64) -> i64 {
        i64::from_le(self.inner.get_and_set_i64(offset, value.to_le()))
    }

    /// Write a 4-byte LE length prefix followed by the ASCII/UTF-8 bytes of `s`.
    /// Returns the total bytes written (`4 + s.len()`).
    #[inline]
    pub fn put_string_ascii(&self, offset: usize, s: &str) -> usize {
        let bytes = s.as_bytes();
        self.bounds_check(offset, 4 + bytes.len());
        self.put_int(offset, bytes.len() as i32);
        self.put_bytes(offset + 4, bytes);
        4 + bytes.len()
    }

    /// Write a 4-byte LE length prefix followed by raw `bytes`. Returns `4 + bytes.len()`.
    #[inline]
    pub fn put_length_prefixed_bytes(&self, offset: usize, bytes: &[u8]) -> usize {
        self.bounds_check(offset, 4 + bytes.len());
        self.put_int(offset, bytes.len() as i32);
        self.put_bytes(offset + 4, bytes);
        4 + bytes.len()
    }

    /// Read a 4-byte LE length prefix followed by ASCII/UTF-8 bytes.
    pub fn get_string_ascii(&self, offset: usize) -> String {
        let len = self.get_int(offset);
        if len <= 0 {
            return String::new();
        }
        let len = len as usize;
        let payload_off = offset.checked_add(4).expect("buffer offset overflow");
        self.bounds_check(payload_off, len);
        let mut buf = vec![0u8; len];
        self.get_bytes(payload_off, &mut buf);
        String::from_utf8(buf)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    }

    /// Read a 4-byte LE length prefix followed by ASCII/UTF-8 bytes, returning `Err` if malformed/truncated.
    pub fn try_get_string_ascii(&self, offset: usize) -> Result<String, &'static str> {
        let Some(payload_off) = offset.checked_add(4) else {
            return Err("string length header out of bounds");
        };
        if payload_off > self.len() {
            return Err("string length header out of bounds");
        }
        let raw_len = self.get_int(offset);
        if raw_len < 0 {
            return Err("negative string length");
        }
        let len = raw_len as usize;
        let Some(end) = payload_off.checked_add(len) else {
            return Err("string payload out of bounds");
        };
        if end > self.len() {
            return Err("string payload out of bounds");
        }
        let mut buf = vec![0u8; len];
        self.get_bytes(payload_off, &mut buf);
        Ok(String::from_utf8(buf)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }

    #[inline]
    pub fn store_fence() {
        fence(Ordering::Release);
    }

    #[inline]
    pub fn acquire_fence() {
        fence(Ordering::Acquire);
    }
}

/// Owned cache-line aligned heap buffer backed by [`agrona::buffer::AlignedBuffer`].
#[derive(Debug)]
pub struct AlignedBuffer {
    inner: agrona::buffer::AlignedBuffer,
}

unsafe impl Send for AlignedBuffer {}
unsafe impl Sync for AlignedBuffer {}

impl AlignedBuffer {
    pub fn with_capacity(len: usize) -> Self {
        Self {
            inner: agrona::buffer::AlignedBuffer::new(len),
        }
    }

    #[inline]
    pub fn as_atomic_buffer(&self) -> AtomicBuffer {
        AtomicBuffer::from_unsafe_buffer(unsafe { self.inner.as_unsafe_buffer() })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.inner.capacity()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.capacity() == 0
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.inner.as_slice()
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.inner.as_mut_slice()
    }
}
