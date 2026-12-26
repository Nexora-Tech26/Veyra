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

#[test]
fn stress_to_exhaustion_with_guards() {
    for seed in 0..32usize {
        let mut storage = vec![0xcc; 65536 + 32];
        {
            let mut heap = Heap::new(&mut storage[16..65552]);
            let mut live = Vec::new();
            for i in 0..65537usize {
                let size = 1 + (i * 73 + seed) % 257;
                let align = 1 << ((i + seed) % 9);
                let before = heap.remaining();
                let Some(data) = heap.allocate(size, align) else {
                    assert_eq!(heap.remaining(), before);
                    break;
                };
                assert_eq!(data.as_ptr() as usize % align, 0);
                assert_eq!(data.len(), size);
                let pattern = (i ^ seed) as u8;
                data.fill(pattern);
                live.push((data, pattern));
            }
            assert!(live.len() > 128);
            let tail = heap.remaining();
            if tail != 0 { heap.allocate(tail, 1).unwrap().fill(42); }
            assert!(heap.allocate(1, 1).is_none());
            for (data, pattern) in live {
                assert!(data.iter().all(|&byte| byte == pattern));
            }
        }
        assert_eq!(&storage[..16], &[0xcc; 16]);
        assert_eq!(&storage[65552..], &[0xcc; 16]);
    }
}
