use std::sync::atomic::{fence, AtomicU8, Ordering};

use agrona::buffer::{AtomicBuffer as AgronaAtomicBuffer, AtomicAlignedBuffer, UnsafeBuffer};

/// Non-owning view over a contiguous memory buffer (heap, stack, or shared memory `mmap`),
/// bridged to [`agrona::buffer::UnsafeBuffer`]. Packed into two words on all targets.
#[derive(Debug, Clone, Copy)]
pub struct AtomicBuffer {
    ptr: *mut u8,
    len_and_ro: usize,
}

unsafe impl Send for AtomicBuffer {}
unsafe impl Sync for AtomicBuffer {}

const READ_ONLY_BIT: usize = 1usize << (usize::BITS - 1);
const LEN_MASK: usize = !READ_ONLY_BIT;
const _: () = assert!(std::mem::size_of::<AtomicBuffer>() == 2 * std::mem::size_of::<usize>());

impl AtomicBuffer {
    #[inline]
    pub const fn empty() -> Self {
        Self {
            ptr: std::ptr::NonNull::<u8>::dangling().as_ptr(),
            len_and_ro: 0,
        }
    }

    #[inline]
    fn is_read_only(&self) -> bool {
        (self.len_and_ro & READ_ONLY_BIT) != 0
    }

    #[inline]
    fn inner(&self) -> UnsafeBuffer {
        let len = self.len();
        if len == 0 {
            UnsafeBuffer::empty()
        } else {
            unsafe { UnsafeBuffer::from_raw_parts(self.ptr, len) }
        }
    }

    #[inline]
    pub fn from_unsafe_buffer(inner: UnsafeBuffer) -> Self {
        let len = inner.capacity();
        assert!(len <= LEN_MASK, "buffer length exceeds maximum");
        if len == 0 {
            Self::empty()
        } else {
            Self {
                ptr: inner.raw_ptr(),
                len_and_ro: len,
            }
        }
    }

    #[inline]
    pub fn as_unsafe_buffer(&self) -> UnsafeBuffer {
        self.inner()
    }

    /// Wrap a raw pointer and byte length.
    ///
    /// # Safety
    /// If `ptr` is non-null and `len > 0`, `ptr` must remain valid for `len` bytes across the
    /// lifetime of this handle and all copies, and have writable provenance for mutating methods.
    #[inline]
    pub unsafe fn from_raw(ptr: *mut u8, len: usize) -> Self {
        assert!(len <= LEN_MASK, "buffer length exceeds maximum");
        if ptr.is_null() || len == 0 {
            Self::empty()
        } else {
            Self {
                ptr,
                len_and_ro: len,
            }
        }
    }

    /// Create a read-only view over an immutable byte slice.
    ///
    /// # Safety
    /// `slice` must outlive all uses of the returned handle (and any copies), and the caller must
    /// never invoke mutating or atomic-write methods on the returned handle.
    #[inline]
    pub unsafe fn from_slice(slice: &[u8]) -> Self {
        assert!(slice.len() <= LEN_MASK, "buffer length exceeds maximum");
        if slice.is_empty() {
            Self {
                ptr: std::ptr::NonNull::<u8>::dangling().as_ptr(),
                len_and_ro: READ_ONLY_BIT,
            }
        } else {
            Self {
                ptr: slice.as_ptr() as *mut u8,
                len_and_ro: slice.len() | READ_ONLY_BIT,
            }
        }
    }

    /// Create a view over a mutable byte slice.
    ///
    /// # Safety
    /// `slice` must outlive all uses of the returned handle (and any copies), with no aliasing
    /// Rust references while this handle is accessed.
    #[inline]
    pub unsafe fn from_mut_slice(slice: &mut [u8]) -> Self {
        assert!(slice.len() <= LEN_MASK, "buffer length exceeds maximum");
        if slice.is_empty() {
            Self::empty()
        } else {
            Self {
                ptr: slice.as_mut_ptr(),
                len_and_ro: slice.len(),
            }
        }
    }

    #[inline]
    pub fn as_ptr(&self) -> *mut u8 {
        self.ptr
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len_and_ro & LEN_MASK
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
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
    fn read_plain_bytes(&self, offset: usize, dst: &mut [u8]) {
        self.bounds_check(offset, dst.len());
        if !dst.is_empty() {
            unsafe {
                std::ptr::copy_nonoverlapping(
                    self.ptr.add(offset),
                    dst.as_mut_ptr(),
                    dst.len(),
                );
            }
        }
    }

    #[inline]
    pub fn sub_buffer(&self, offset: usize, len: usize) -> Self {
        self.bounds_check(offset, len);
        let ro_bit = self.len_and_ro & READ_ONLY_BIT;
        if len == 0 {
            Self {
                ptr: std::ptr::NonNull::<u8>::dangling().as_ptr(),
                len_and_ro: ro_bit,
            }
        } else {
            Self {
                ptr: unsafe { self.ptr.add(offset) },
                len_and_ro: len | ro_bit,
            }
        }
    }

    /// # Safety
    /// Backing memory must remain valid for `'a` and have no concurrent mutable access overlapping `[offset..offset+len]`.
    #[inline]
    pub unsafe fn as_slice(&self, offset: usize, len: usize) -> &[u8] {
        self.bounds_check(offset, len);
        if len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(self.ptr.add(offset), len)
        }
    }

    /// # Safety
    /// Backing memory must remain valid and writable for `'a` with exclusive access to `[offset..offset+len]`.
    #[inline]
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn as_mut_slice(&self, offset: usize, len: usize) -> &mut [u8] {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.bounds_check(offset, len);
        if len == 0 {
            &mut []
        } else {
            std::slice::from_raw_parts_mut(self.ptr.add(offset), len)
        }
    }

    /// Non-atomic bulk copy from `src` into `[offset..offset+src.len())`.
    ///
    /// # Safety
    /// Backing memory must be writable and exclusively written by the caller (no concurrent
    /// readers or writers to the target byte range until synchronized via an atomic release).
    #[inline]
    pub unsafe fn copy_from_slice_plain(&self, offset: usize, src: &[u8]) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.bounds_check(offset, src.len());
        if !src.is_empty() {
            std::ptr::copy_nonoverlapping(src.as_ptr(), self.ptr.add(offset), src.len());
        }
    }

    /// Non-atomic bulk copy from `src[src_offset..src_offset+len]` into `self[offset..offset+len]`.
    ///
    /// # Safety
    /// Target memory must be writable and unaliased for reads/writes, and `src` bytes must not
    /// be concurrently modified, until synchronized via an atomic release.
    #[inline]
    pub unsafe fn copy_from_buffer_plain(
        &self,
        offset: usize,
        src: &AtomicBuffer,
        src_offset: usize,
        len: usize,
    ) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.bounds_check(offset, len);
        src.bounds_check(src_offset, len);
        if len > 0 {
            std::ptr::copy_nonoverlapping(src.ptr.add(src_offset), self.ptr.add(offset), len);
        }
    }

    /// Non-atomic bulk fill of `len` bytes starting at `offset` with `value`.
    ///
    /// # Safety
    /// Target memory must be writable and free of concurrent reads/writes until synchronized
    /// via an atomic release.
    #[inline]
    pub unsafe fn write_bytes_plain(&self, offset: usize, len: usize, value: u8) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.bounds_check(offset, len);
        if len > 0 {
            std::ptr::write_bytes(self.ptr.add(offset), value, len);
        }
    }

    #[inline]
    pub fn set_memory(&self, offset: usize, len: usize, value: u8) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.inner().set_memory_relaxed(offset, len, value);
    }

    #[inline]
    pub fn set_memory_relaxed(&self, offset: usize, len: usize, value: u8) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.inner().set_memory_relaxed(offset, len, value);
    }

    #[inline]
    pub fn put_bytes(&self, offset: usize, src: &[u8]) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.inner().put_bytes_relaxed(offset, src);
    }

    #[inline]
    pub fn put_bytes_relaxed(&self, offset: usize, src: &[u8]) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.inner().put_bytes_relaxed(offset, src);
    }

    #[inline]
    pub fn put_bytes_from(&self, offset: usize, src: &AtomicBuffer, src_offset: usize, len: usize) {
        self.put_buffer_relaxed(offset, src, src_offset, len);
    }

    #[inline]
    pub fn put_buffer_relaxed(
        &self,
        offset: usize,
        src: &AtomicBuffer,
        src_offset: usize,
        len: usize,
    ) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        if src.is_read_only() {
            src.bounds_check(src_offset, len);
            if len > 0 {
                let bytes = unsafe { std::slice::from_raw_parts(src.ptr.add(src_offset), len) };
                self.inner().put_bytes_relaxed(offset, bytes);
            } else {
                self.bounds_check(offset, 0);
            }
        } else {
            self.inner()
                .put_buffer_relaxed(offset, &src.inner(), src_offset, len);
        }
    }

    #[inline]
    pub fn get_bytes(&self, offset: usize, dst: &mut [u8]) {
        self.get_bytes_relaxed(offset, dst);
    }

    #[inline]
    pub fn get_bytes_relaxed(&self, offset: usize, dst: &mut [u8]) {
        if self.is_read_only() {
            self.read_plain_bytes(offset, dst);
        } else {
            self.inner().get_bytes_relaxed(offset, dst);
        }
    }

    #[inline]
    pub fn get_byte(&self, offset: usize) -> u8 {
        if self.is_read_only() {
            self.bounds_check(offset, 1);
            unsafe { *self.ptr.add(offset) }
        } else {
            self.inner().get_u8_plain(offset)
        }
    }

    #[inline]
    pub fn put_byte(&self, offset: usize, value: u8) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.inner().put_u8_plain(offset, value);
    }

    #[inline]
    pub fn get_byte_volatile(&self, offset: usize) -> u8 {
        if self.is_read_only() {
            self.get_byte(offset)
        } else {
            self.inner().get_u8_volatile(offset)
        }
    }

    #[inline]
    pub fn put_byte_release(&self, offset: usize, value: u8) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.bounds_check(offset, 1);
        unsafe {
            (*(self.ptr.add(offset) as *const AtomicU8)).store(value, Ordering::Release);
        }
    }

    #[inline]
    pub fn get_short(&self, offset: usize) -> i16 {
        let mut bytes = [0u8; 2];
        self.get_bytes_relaxed(offset, &mut bytes);
        i16::from_le_bytes(bytes)
    }

    #[inline]
    pub fn put_short(&self, offset: usize, value: i16) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.inner().put_bytes_relaxed(offset, &value.to_le_bytes());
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
        let mut bytes = [0u8; 2];
        self.get_bytes_relaxed(offset, &mut bytes);
        i16::from_be_bytes(bytes)
    }

    #[inline]
    pub fn put_short_be(&self, offset: usize, value: i16) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.inner().put_bytes_relaxed(offset, &value.to_be_bytes());
    }

    #[inline]
    pub fn get_int(&self, offset: usize) -> i32 {
        if !self.is_read_only() && ((self.ptr as usize).wrapping_add(offset) & 3) == 0 {
            self.inner().get_i32_opaque_le(offset)
        } else {
            let mut bytes = [0u8; 4];
            self.get_bytes_relaxed(offset, &mut bytes);
            i32::from_le_bytes(bytes)
        }
    }

    #[inline]
    pub fn put_int(&self, offset: usize, value: i32) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        if ((self.ptr as usize).wrapping_add(offset) & 3) == 0 {
            self.inner().put_i32_opaque_le(offset, value);
        } else {
            self.inner().put_bytes_relaxed(offset, &value.to_le_bytes());
        }
    }

    #[inline]
    pub fn get_long(&self, offset: usize) -> i64 {
        if !self.is_read_only() && ((self.ptr as usize).wrapping_add(offset) & 7) == 0 {
            self.inner().get_i64_opaque_le(offset)
        } else {
            let mut bytes = [0u8; 8];
            self.get_bytes_relaxed(offset, &mut bytes);
            i64::from_le_bytes(bytes)
        }
    }

    #[inline]
    pub fn put_long(&self, offset: usize, value: i64) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        if ((self.ptr as usize).wrapping_add(offset) & 7) == 0 {
            self.inner().put_i64_opaque_le(offset, value);
        } else {
            self.inner().put_bytes_relaxed(offset, &value.to_le_bytes());
        }
    }

    #[inline]
    pub fn get_int_relaxed(&self, offset: usize) -> i32 {
        if !self.is_read_only() && ((self.ptr as usize).wrapping_add(offset) & 3) == 0 {
            self.inner().get_i32_opaque_le(offset)
        } else {
            let mut bytes = [0u8; 4];
            self.get_bytes_relaxed(offset, &mut bytes);
            i32::from_le_bytes(bytes)
        }
    }

    #[inline]
    pub fn put_int_relaxed(&self, offset: usize, value: i32) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.inner().put_i32_opaque_le(offset, value);
    }

    #[inline]
    pub fn get_int_acquire(&self, offset: usize) -> i32 {
        if !self.is_read_only() && ((self.ptr as usize).wrapping_add(offset) & 3) == 0 {
            self.inner().get_i32_acquire_le(offset)
        } else {
            let mut bytes = [0u8; 4];
            self.get_bytes_relaxed(offset, &mut bytes);
            fence(Ordering::Acquire);
            i32::from_le_bytes(bytes)
        }
    }

    #[inline]
    pub fn get_int_volatile(&self, offset: usize) -> i32 {
        if !self.is_read_only() && ((self.ptr as usize).wrapping_add(offset) & 3) == 0 {
            i32::from_le(self.inner().get_i32_volatile(offset))
        } else {
            fence(Ordering::SeqCst);
            let mut bytes = [0u8; 4];
            self.get_bytes_relaxed(offset, &mut bytes);
            fence(Ordering::SeqCst);
            i32::from_le_bytes(bytes)
        }
    }

    #[inline]
    pub fn put_int_release(&self, offset: usize, value: i32) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.inner().put_i32_release_le(offset, value);
    }

    #[inline]
    pub fn put_int_ordered(&self, offset: usize, value: i32) {
        self.put_int_release(offset, value);
    }

    #[inline]
    pub fn cas_int(&self, offset: usize, expected: i32, updated: i32) -> bool {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.inner()
            .compare_and_set_i32(offset, expected.to_le(), updated.to_le())
    }

    #[inline]
    pub fn get_and_add_int(&self, offset: usize, delta: i32) -> i32 {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        #[cfg(target_endian = "little")]
        {
            self.inner().get_and_add_i32(offset, delta)
        }
        #[cfg(not(target_endian = "little"))]
        {
            let inner = self.inner();
            let mut cur = i32::from_le(inner.get_i32_volatile(offset));
            loop {
                let next = cur.wrapping_add(delta);
                let prev = inner.compare_and_exchange_i32(offset, cur.to_le(), next.to_le());
                if prev == cur.to_le() {
                    return cur;
                }
                cur = i32::from_le(prev);
            }
        }
    }

    #[inline]
    pub fn get_and_add_int_release(&self, offset: usize, delta: i32) -> i32 {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        #[cfg(target_endian = "little")]
        {
            self.inner().add_i32_release(offset, delta)
        }
        #[cfg(not(target_endian = "little"))]
        {
            self.get_and_add_int(offset, delta)
        }
    }

    #[inline]
    pub fn get_long_relaxed(&self, offset: usize) -> i64 {
        if !self.is_read_only() && ((self.ptr as usize).wrapping_add(offset) & 7) == 0 {
            self.inner().get_i64_opaque_le(offset)
        } else {
            let mut bytes = [0u8; 8];
            self.get_bytes_relaxed(offset, &mut bytes);
            i64::from_le_bytes(bytes)
        }
    }

    #[inline]
    pub fn put_long_relaxed(&self, offset: usize, value: i64) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.inner().put_i64_opaque_le(offset, value);
    }

    #[inline]
    pub fn get_long_acquire(&self, offset: usize) -> i64 {
        if !self.is_read_only() && ((self.ptr as usize).wrapping_add(offset) & 7) == 0 {
            self.inner().get_i64_acquire_le(offset)
        } else {
            let mut bytes = [0u8; 8];
            self.get_bytes_relaxed(offset, &mut bytes);
            fence(Ordering::Acquire);
            i64::from_le_bytes(bytes)
        }
    }

    #[inline]
    pub fn get_long_volatile(&self, offset: usize) -> i64 {
        if !self.is_read_only() && ((self.ptr as usize).wrapping_add(offset) & 7) == 0 {
            i64::from_le(self.inner().get_i64_volatile(offset))
        } else {
            fence(Ordering::SeqCst);
            let mut bytes = [0u8; 8];
            self.get_bytes_relaxed(offset, &mut bytes);
            fence(Ordering::SeqCst);
            i64::from_le_bytes(bytes)
        }
    }

    #[inline]
    pub fn put_long_release(&self, offset: usize, value: i64) {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.inner().put_i64_release_le(offset, value);
    }

    #[inline]
    pub fn cas_long(&self, offset: usize, expected: i64, updated: i64) -> bool {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        self.inner()
            .compare_and_set_i64(offset, expected.to_le(), updated.to_le())
    }

    #[inline]
    pub fn get_and_add_long(&self, offset: usize, delta: i64) -> i64 {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        #[cfg(target_endian = "little")]
        {
            self.inner().get_and_add_i64(offset, delta)
        }
        #[cfg(not(target_endian = "little"))]
        {
            let inner = self.inner();
            let mut cur = i64::from_le(inner.get_i64_volatile(offset));
            loop {
                let next = cur.wrapping_add(delta);
                let prev = inner.compare_and_exchange_i64(offset, cur.to_le(), next.to_le());
                if prev == cur.to_le() {
                    return cur;
                }
                cur = i64::from_le(prev);
            }
        }
    }

    #[inline]
    pub fn get_and_add_long_release(&self, offset: usize, delta: i64) -> i64 {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        #[cfg(target_endian = "little")]
        {
            self.inner().add_i64_release(offset, delta)
        }
        #[cfg(not(target_endian = "little"))]
        {
            self.get_and_add_long(offset, delta)
        }
    }

    #[inline]
    pub fn get_and_set_long(&self, offset: usize, value: i64) -> i64 {
        debug_assert!(!self.is_read_only(), "write to read-only AtomicBuffer");
        i64::from_le(self.inner().get_and_set_i64(offset, value.to_le()))
    }

    /// Write a 4-byte LE length prefix followed by the ASCII/UTF-8 bytes of `s`.
    /// Returns the total bytes written (`4 + s.len()`).
    #[inline]
    pub fn put_string_ascii(&self, offset: usize, s: &str) -> usize {
        self.put_length_prefixed_bytes(offset, s.as_bytes())
    }

    /// Write a 4-byte LE length prefix followed by raw `bytes`. Returns `4 + bytes.len()`.
    #[inline]
    pub fn put_length_prefixed_bytes(&self, offset: usize, bytes: &[u8]) -> usize {
        let len_i32 = i32::try_from(bytes.len()).expect("length exceeds i32::MAX");
        let total = 4usize.checked_add(bytes.len()).expect("length overflow");
        self.bounds_check(offset, total);
        self.put_int(offset, len_i32);
        self.put_bytes(offset + 4, bytes);
        total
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

/// Owned cache-line aligned heap buffer backed by [`agrona::buffer::AtomicAlignedBuffer`].
#[derive(Debug)]
pub struct AlignedBuffer {
    inner: AtomicAlignedBuffer,
}

impl AlignedBuffer {
    pub fn with_capacity(len: usize) -> Self {
        Self {
            inner: AtomicAlignedBuffer::new(len),
        }
    }

    /// Returns a raw [`AtomicBuffer`] view over this buffer.
    ///
    /// # Safety
    /// Caller must ensure `self` outlives all uses of the returned `AtomicBuffer` (and any copies)
    /// and respects Rust aliasing rules against [`as_slice_mut`](Self::as_slice_mut)/[`as_mut_slice`](Self::as_mut_slice).
    #[inline]
    pub unsafe fn as_atomic_buffer(&self) -> AtomicBuffer {
        AtomicBuffer::from_unsafe_buffer(self.inner.as_unsafe_buffer())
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
    pub fn as_slice_mut(&mut self) -> &[u8] {
        self.inner.as_slice_mut()
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.inner.as_mut_slice()
    }
}
