//! One-shot retained storage for the loader-to-kernel entry ABI.
//! The wire bytes are not a Rust structure and are never read from an arbitrary
//! address submitted by a caller.
use core::{cell::UnsafeCell, sync::atomic::{AtomicU8, Ordering}};

pub const ABI: u64 = 1;
const ALIGN: u64 = 16;
const EMPTY: u8 = 0;
const WRITING: u8 = 1;
const READY: u8 = 2;
const CONSUMED: u8 = 3;

#[derive(Debug,PartialEq,Eq)]
pub enum Error { Protocol, Layout, Range, State }

#[repr(C,align(16))]
pub struct Storage<const N: usize> {
    bytes: UnsafeCell<[u8;N]>,
    state: AtomicU8,
}

// Only the winning publisher can write, and only the winning receiver can
// read. Release/acquire establishes visibility; storage is not reused.
unsafe impl<const N:usize> Sync for Storage<N> {}

impl<const N:usize> Storage<N> {
    pub const fn new() -> Self {
        Self { bytes: UnsafeCell::new([0;N]), state: AtomicU8::new(EMPTY) }
    }

    fn address(&self) -> u64 { self.bytes.get() as u64 }

    // Include the ownership state and alignment padding, not only the wire packet.
    pub fn extent(&self)->(u64,u64) {
        (self.address(),core::mem::size_of::<Self>() as u64)
    }

    pub fn publish(&self, bytes: [u8;N]) -> Result<u64,Error> {
        self.state.compare_exchange(EMPTY,WRITING,Ordering::Acquire,Ordering::Relaxed)
            .map_err(|_|Error::State)?;
        // One writer, not visible to any reader while WRITING.
        unsafe { self.bytes.get().write(bytes); }
        self.state.store(READY,Ordering::Release);
        Ok(self.address())
    }

    pub fn receive(&self,address:u64,size:u64,version:u64) -> Result<[u8;N],Error> {
        if version != ABI { return Err(Error::Protocol); }
        if N == 0 || size != N as u64 { return Err(Error::Layout); }
        if address == 0 || address % ALIGN != 0 || address.checked_add(size).is_none()
            || address != self.address() { return Err(Error::Range); }
        self.state.compare_exchange(READY,CONSUMED,Ordering::Acquire,Ordering::Relaxed)
            .map_err(|_|Error::State)?;
        // Read from the trusted self storage, never the numerical address.
        // No subsequent publication is possible, even after consumption.
        Ok(unsafe { self.bytes.get().read() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_entry_contract() {
        let s=Storage::<3384>::new();
        let data=core::array::from_fn(|i|i as u8);
        let addr=s.publish(data).unwrap();
        assert_eq!(addr%ALIGN,0);
        assert_eq!(s.extent(),(addr,3392));
        assert_eq!(s.receive(addr,3384,ABI),Ok(data));
        assert_eq!(s.receive(addr,3384,ABI),Err(Error::State));
        assert_eq!(s.publish(data),Err(Error::State));
    }
    #[test]
    fn rejects_invalid_entry_args_without_consumption() {
        let s=Storage::<3384>::new();
        let addr=s.publish([0x42;3384]).unwrap();
        for version in [0,2,u64::MAX] {
            assert_eq!(s.receive(addr,3384,version),Err(Error::Protocol));
        }
        for size in [0,3383,3385,u64::MAX] {
            assert_eq!(s.receive(addr,size,ABI),Err(Error::Layout));
        }
        for address in [0,addr+1,addr+16,u64::MAX-15] {
            assert_eq!(s.receive(address,3384,ABI),Err(Error::Range));
        }
        assert_eq!(s.receive(addr,3384,ABI),Ok([0x42;3384]));
    }
    #[test]
    fn cannot_receive_unpublished_or_publish_twice() {
        let s=Storage::<3384>::new();
        assert_eq!(s.receive(s.address(),3384,ABI),Err(Error::State));
        let addr=s.publish([1;3384]).unwrap();
        assert_eq!(s.publish([2;3384]),Err(Error::State));
        assert_eq!(s.receive(addr,3384,ABI),Ok([1;3384]));
    }
    #[test]
    fn only_one_concurrent_receiver() {
        let s=Storage::<3384>::new();
        let addr=s.publish([0x55;3384]).unwrap();
        let (a,b)=std::thread::scope(|scope| {
            let a=scope.spawn(|| s.receive(addr,3384,ABI));
            let b=scope.spawn(|| s.receive(addr,3384,ABI));
            (a.join().unwrap(),b.join().unwrap())
        });
        assert!((a==Ok([0x55;3384]) && b==Err(Error::State)) ||
                (b==Ok([0x55;3384]) && a==Err(Error::State)));
    }
}
