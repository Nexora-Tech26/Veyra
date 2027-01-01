//! Dedicated BSP entry stack. The low page contains a software canary, not
//! an unmapped guard page: the firmware page tables remain active for now.
pub const BYTES: u64 = 256 * 1024;
pub const GUARD_BYTES: u64 = 4096;
const PAGE: u64 = 4096;
const GUARD_WORDS: usize = (GUARD_BYTES / 8) as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error { Layout, Range, Alignment, Guard }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds { pub base: u64, pub top: u64 }

impl Bounds {
    pub fn new(base:u64, bytes:u64) -> Result<Self,Error> {
        if bytes != BYTES { return Err(Error::Layout); }
        if base == 0 { return Err(Error::Range); }
        if base % PAGE != 0 { return Err(Error::Alignment); }
        let top=base.checked_add(bytes).ok_or(Error::Range)?;
        Ok(Self{base,top})
    }
    pub fn contains(self, sp:u64) -> bool { self.base <= sp && sp < self.top }

    pub fn check_switch(self, old:u64, requested_top:u64) -> Result<(),Error> {
        if requested_top%16!=0 { return Err(Error::Alignment); }
        if requested_top!=self.top || old==0 || self.contains(old) {
            return Err(Error::Range);
        }
        Ok(())
    }

    pub fn check_live(self,sp:u64) -> Result<(),Error> {
        // Called from the non-leaf Win64 kernel body (not the raw entry
        // instruction, where the return address makes RSP mod 16 == 8).
        if sp < self.base+GUARD_BYTES || sp >= self.top { return Err(Error::Range); }
        if sp % 16 != 0 { return Err(Error::Alignment); }
        Ok(())
    }
}

fn word(i:usize) -> u64 { 0x56454c495853544bu64 ^ (i as u64).wrapping_mul(0x9e3779b97f4a7c15) }
fn guard_ok(mut read: impl FnMut(usize)->u64) -> bool {
    (0..GUARD_WORDS).all(|i|read(i)==word(i))
}

#[cfg(target_os="uefi")]
#[repr(C,align(4096))]
struct Stack([u8;BYTES as usize]);
#[cfg(target_os="uefi")]
static mut BSP_STACK: Stack = Stack([0;BYTES as usize]);

#[cfg(target_os="uefi")]
pub fn bounds() -> Result<Bounds,Error> {
    Bounds::new(core::ptr::addr_of!(BSP_STACK) as u64,BYTES)
}

#[cfg(target_os="uefi")]
#[inline(always)]
pub fn rsp() -> u64 {
    let v:u64;
    unsafe { core::arch::asm!("mov {}, rsp",out(reg)v,options(nomem,nostack,preserves_flags)); }
    v
}

#[cfg(target_os="uefi")]
pub unsafe fn init_guard() {
    // Only the BSP initializes, before switching away from the UEFI stack.
    let p=core::ptr::addr_of_mut!(BSP_STACK).cast::<u64>();
    for i in 0..GUARD_WORDS { p.add(i).write_volatile(word(i)); }
}

#[cfg(all(target_os="uefi",feature="test-stack-guard"))]
pub unsafe fn corrupt_guard() {
    core::ptr::addr_of_mut!(BSP_STACK).cast::<u64>().add(GUARD_WORDS-1).write_volatile(0);
}

#[cfg(target_os="uefi")]
pub fn check_guard() -> Result<(),Error> {
    let p=core::ptr::addr_of!(BSP_STACK).cast::<u64>();
    if guard_ok(|i|unsafe { p.add(i).read_volatile() }) { Ok(()) } else { Err(Error::Guard) }
}

// Safety: the caller checked that the top is the exact trusted stack end,
// the entire range is retained in the final map, and UEFI mapping is active.
// No Rust frame or reference on the old stack is used after changing RSP.
#[cfg(target_os="uefi")]
#[inline(never)]
pub unsafe fn switch(top:u64,address:u64,size:u64,version:u64) -> ! {
    core::arch::asm!(
        "cli",
        "cld",
        "mov rsp, r9",
        "xor ebp, ebp",
        "sub rsp, 32",
        "call {entry}",
        "ud2",
        entry=sym crate::velix_entry,
        in("r9")top,
        in("rcx")address,
        in("rdx")size,
        in("r8")version,
        options(noreturn)
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_aligned_range() {
        let b=Bounds::new(0x100000,BYTES).unwrap();
        assert_eq!(b.top,0x140000);
        assert!(b.contains(b.base));
        assert!(!b.contains(b.top));
        for (base,bytes,e) in [(0,BYTES,Error::Range),(0x100001,BYTES,Error::Alignment),
            (0x100000,BYTES-1,Error::Layout),(u64::MAX-4095,BYTES,Error::Range)] {
            assert_eq!(Bounds::new(base,bytes),Err(e));
        }
    }
    #[test]
    fn rejects_bad_transition() {
        let b=Bounds::new(0x100000,BYTES).unwrap();
        assert_eq!(b.check_switch(0x80000,b.top),Ok(()));
        assert_eq!(b.check_switch(0x80000,b.top-8),Err(Error::Alignment));
        assert_eq!(b.check_switch(0x80000,b.top-16),Err(Error::Range));
        assert_eq!(b.check_switch(b.base,b.top),Err(Error::Range));
        assert_eq!(b.check_switch(0,b.top),Err(Error::Range));
    }
    #[test]
    fn verifies_live_stack_bounds() {
        let b=Bounds::new(0x100000,BYTES).unwrap();
        assert_eq!(b.check_live(b.top-16),Ok(()));
        assert_eq!(b.check_live(b.base+GUARD_BYTES),Ok(()));
        for sp in [b.base-16,b.base,b.base+GUARD_BYTES-16,b.top,b.top+16] {
            assert_eq!(b.check_live(sp),Err(Error::Range));
        }
        assert_eq!(b.check_live(b.top-8),Err(Error::Alignment));
    }
    #[test]
    fn entire_guard_page_checked() {
        let mut words=core::array::from_fn::<_,GUARD_WORDS,_>(word);
        assert!(guard_ok(|i|words[i]));
        for i in [0,GUARD_WORDS/2,GUARD_WORDS-1] {
            words[i]^=1;
            assert!(!guard_ok(|j|words[j]));
            words[i]^=1;
        }
    }
}
