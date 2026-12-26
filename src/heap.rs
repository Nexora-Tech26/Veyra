//! Early single-owner bump heap. Returned slices cannot overlap.
pub struct Heap<'a> {
    tail: &'a mut [u8],
}

impl<'a> Heap<'a> {
    pub fn new(storage: &'a mut [u8]) -> Self {
        Self { tail: storage }
    }

    pub fn remaining(&self) -> usize {
        self.tail.len()
    }

    pub fn allocate(&mut self, size: usize, align: usize) -> Option<&'a mut [u8]> {
        if size == 0 || !align.is_power_of_two() {
            return None;
        }
        let padding = (self.tail.as_ptr() as usize).wrapping_neg() & (align - 1);
        let end = padding.checked_add(size)?;
        if end > self.tail.len() {
            return None;
        }
        let (prefix, rest) = core::mem::take(&mut self.tail).split_at_mut(end);
        self.tail = rest;
        Some(&mut prefix[padding..])
    }
}

#[test]
fn unaligned_start_and_independent_blocks() {
    let mut bytes = [0; 1025];
    let mut heap = Heap::new(&mut bytes[1..]);
    let first = heap.allocate(13, 1).unwrap();
    first.fill(7);
    for align in [2, 4, 8, 16, 32, 64, 128, 256] {
        let block = heap.allocate(7, align).unwrap();
        assert_eq!(block.as_ptr() as usize % align, 0);
        block.fill(9);
    }
    assert_eq!(first, &[7; 13]);
}

#[test]
fn errors_preserve_capacity() {
    let mut bytes = [0; 16];
    let mut heap = Heap::new(&mut bytes);
    for (size, align) in [(0, 1), (1, 0), (1, 3), (17, 1), (usize::MAX, 64)] {
        assert!(heap.allocate(size, align).is_none());
        assert_eq!(heap.remaining(), 16);
    }
    assert_eq!(heap.allocate(16, 1).unwrap().len(), 16);
    assert_eq!(heap.remaining(), 0);
    assert!(heap.allocate(1, 1).is_none());
}
