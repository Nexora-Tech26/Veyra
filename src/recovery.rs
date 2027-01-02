//! Image-owned, single-BSP recovery state storage. It is not a recovery
//! executor: the prepared marker does not authorize control-register writes.
use core::{ptr::{read_volatile,write_volatile},sync::atomic::{compiler_fence,Ordering}};
pub const PAGE:u64=4096;
pub const CAPACITY:usize=512;
pub const WORDS:usize=49;
pub const CHECKSUM:usize=WORDS-1;
pub const BYTES:u64=WORDS as u64*8;
pub const MARKER:u64=u64::from_le_bytes(*b"VELIXRD2");
const MAGIC:u64=u64::from_le_bytes(*b"VELIXRS2");
const TRAMPOLINE:usize=16;
const DECISION:usize=20;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {Address,Mapping,Ownership,Occupied,Marker,Layout,Checksum,Nested,Stale,Padding,Controls,Geometry}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Record{pub words:[u64;WORDS]}
pub fn digest(words:&[u64])->u64{
    words.iter().flat_map(|w|w.to_le_bytes()).fold(0xcbf2_9ce4_8422_2325,|h,b|(h^u64::from(b)).wrapping_mul(0x100_0000_01b3))
}
impl Record{
    pub fn new(base:u64,tr:[u64;TRAMPOLINE],ad:[u64;DECISION],stack:[u64;4])->Result<Self,Error>{
        if base==0||base%PAGE!=0||base.checked_add(PAGE).filter(|&v|v<=1<<56).is_none(){return Err(Error::Address);}
        let mut words=[0;WORDS];
        // generation=1, state=prepared (not armed), exact nested extents.
        words[..8].copy_from_slice(&[MAGIC,2,BYTES,base,1,1,TRAMPOLINE as u64,DECISION as u64]);
        words[8..24].copy_from_slice(&tr);
        words[24..44].copy_from_slice(&ad);
        words[44..48].copy_from_slice(&stack);
        words[CHECKSUM]=digest(&words[..CHECKSUM]);
        let r=Self{words};r.check(base)?;Ok(r)
    }
    fn check(&self,base:u64)->Result<(),Error>{
        let w=&self.words;
        if w[..8]!=[MAGIC,2,BYTES,base,1,1,TRAMPOLINE as u64,DECISION as u64]{return Err(Error::Layout);}
        if w[CHECKSUM]!=digest(&w[..CHECKSUM]){return Err(Error::Checksum);}
        let tr=&w[8..24];let ad=&w[24..44];
        if tr[..3]!=[u64::from_le_bytes(*b"VLTRAMP1"),1,128]||
            ad[..3]!=[u64::from_le_bytes(*b"VELIXAD1"),1,160]||
            tr[15]!=digest(&tr[..15])||ad[19]!=digest(&ad[..19])||
            tr[3..8]!=ad[3..8]||tr[8]!=ad[8]&0xffff||tr[9]!=ad[9]||
            tr[14]!=ad[13]||tr[15]!=ad[11]||ad[18]&0x700!=0x700{
            return Err(Error::Nested);
        }
        let [lo,floor,top,entry]=self.stack();
        let bsp_base=tr[10].checked_sub(PAGE).ok_or(Error::Geometry)?;
        let slot_end=base.checked_add(PAGE).ok_or(Error::Geometry)?;
        if lo==0||lo%PAGE!=0||top.checked_sub(lo)!=Some(65536)||floor!=lo+PAGE||
            top>1<<56||entry!=top-40||entry%16!=8||entry-floor<16384||
            tr[11].checked_sub(bsp_base)!=Some(256*1024)||
            (lo<tr[11]&&bsp_base<top)||(lo<slot_end&&base<top){
            return Err(Error::Geometry);
        }
        Ok(())
    }
    pub fn stack(&self)->[u64;4]{self.words[44..48].try_into().unwrap()}
}
#[repr(C,align(4096))]
pub struct Slot{words:[u64;CAPACITY]}
const _:()=assert!(core::mem::size_of::<Slot>()==PAGE as usize);
const _:()=assert!(core::mem::align_of::<Slot>()==PAGE as usize);
impl Slot{
    pub const fn new()->Self{Self{words:[0;CAPACITY]}}
    // Caller proves image ownership, identity RW mappings and sole BSP use
    // before dereferencing. No reference is formed to the shared static.
    pub unsafe fn publish(slot:*mut Self,record:&Record)->Result<(),Error>{
        let base=slot as u64;
        record.check(base)?;
        let p=slot.cast::<u64>();
        for i in 0..CAPACITY{if read_volatile(p.add(i))!=0{return Err(Error::Occupied);}}
        for (i,&word) in record.words.iter().enumerate(){write_volatile(p.add(i),word);}
        // On this single BSP, with interrupts masked, publish the marker last.
        // This is not a multi-CPU synchronization protocol or crash guarantee.
        compiler_fence(Ordering::Release);
        write_volatile(p.add(CAPACITY-1),MARKER);
        Ok(())
    }
    pub unsafe fn verify(slot:*const Self,expected:&Record)->Result<Record,Error>{
        let p=slot.cast::<u64>();
        if read_volatile(p.add(CAPACITY-1))!=MARKER{return Err(Error::Marker);}
        compiler_fence(Ordering::Acquire);
        let mut actual=Record{words:[0;WORDS]};
        for (i,w) in actual.words.iter_mut().enumerate(){*w=read_volatile(p.add(i));}
        actual.check(slot as u64)?;
        for i in WORDS..CAPACITY-1{if read_volatile(p.add(i))!=0{return Err(Error::Padding);}}
        compiler_fence(Ordering::Acquire);
        if read_volatile(p.add(CAPACITY-1))!=MARKER{return Err(Error::Marker);}
        if actual!=*expected{return Err(Error::Stale);}
        Ok(actual)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn record(p:*const Slot)->Record{
        let mut tr=[0;TRAMPOLINE];let mut ad=[0;DECISION];
        tr[..3].copy_from_slice(&[u64::from_le_bytes(*b"VLTRAMP1"),1,128]);
        tr[3..10].copy_from_slice(&[0x80010001,0x1000,0x20,0xd00,0,8,0x2000]);
        tr[10]=0x201000;tr[11]=0x240000;
        tr[15]=digest(&tr[..15]);
        ad[..3].copy_from_slice(&[u64::from_le_bytes(*b"VELIXAD1"),1,160]);
        ad[3..10].copy_from_slice(&tr[3..10]);ad[8]|=(40<<16)|(4<<24);
        ad[11]=tr[15];ad[18]=0x700;ad[19]=digest(&ad[..19]);
        Record::new(p as u64,tr,ad,[0x300000,0x301000,0x310000,0x30ffd8]).unwrap()
    }
    #[test]fn page_layout(){assert_eq!(core::mem::size_of::<Slot>(),4096);assert_eq!(core::mem::align_of::<Slot>(),4096);assert_eq!(BYTES,392);}
    #[test]fn actual_publish_and_verify(){let mut s=Slot::new();let p=&mut s as *mut Slot;let r=record(p);unsafe{
        assert_eq!(Slot::verify(p,&r),Err(Error::Marker));Slot::publish(p,&r).unwrap();
        assert_eq!(Slot::verify(p,&r),Ok(r));assert_eq!(Slot::publish(p,&r),Err(Error::Occupied));assert_eq!(Slot::verify(p,&r),Ok(r));
    }}
    #[test]fn corrupt_payload(){let mut s=Slot::new();let p=&mut s as *mut Slot;let r=record(p);unsafe{
        Slot::publish(p,&r).unwrap();write_volatile(p.cast::<u64>().add(12),r.words[12]^1);assert_eq!(Slot::verify(p,&r),Err(Error::Checksum));
    }}
    #[test]fn marker_and_padding(){let mut s=Slot::new();let p=&mut s as *mut Slot;let r=record(p);unsafe{
        Slot::publish(p,&r).unwrap();write_volatile(p.cast::<u64>().add(CAPACITY-2),1);assert_eq!(Slot::verify(p,&r),Err(Error::Padding));
        write_volatile(p.cast::<u64>().add(CAPACITY-2),0);write_volatile(p.cast::<u64>().add(CAPACITY-1),0);assert_eq!(Slot::verify(p,&r),Err(Error::Marker));
    }}
    #[test]fn reject_resealed_nested_corruption(){let mut s=Slot::new();let p=&mut s as *mut Slot;let mut r=record(p);r.words[12]^=1;r.words[CHECKSUM]=digest(&r.words[..CHECKSUM]);assert_eq!(r.check(p as u64),Err(Error::Nested));}
    #[test]fn reject_resealed_stale_valid_record(){let mut s=Slot::new();let p=&mut s as *mut Slot;let r=record(p);let mut stale=r;
        stale.words[36]^=1; // changed MP receipt in nested decision
        stale.words[43]=digest(&stale.words[24..43]);stale.words[CHECKSUM]=digest(&stale.words[..CHECKSUM]);
        unsafe{Slot::publish(p,&stale).unwrap();assert_eq!(Slot::verify(p,&r),Err(Error::Stale));}
    }
    #[test]fn rejects_bad_resealed_stack_geometry(){
        let mut s=Slot::new();let p=&mut s as *mut Slot;let r=record(p);
        for stack in [[0x300000,0x301000,0x310000,0x30ffd0],
                      [0x200000,0x201000,0x210000,0x20ffd8],
                      [p as u64,p as u64+PAGE,p as u64+65536,p as u64+65536-40]]{
            let mut bad=r;bad.words[44..48].copy_from_slice(&stack);
            bad.words[CHECKSUM]=digest(&bad.words[..CHECKSUM]);
            assert_eq!(bad.check(p as u64),Err(Error::Geometry));
        }
    }
    #[test]fn rejects_resealed_relocated_stack(){
        let mut s=Slot::new();let p=&mut s as *mut Slot;let r=record(p);let mut stale=r;
        for w in &mut stale.words[44..48]{*w+=0x10000;}
        stale.words[CHECKSUM]=digest(&stale.words[..CHECKSUM]);
        unsafe{Slot::publish(p,&stale).unwrap();assert_eq!(Slot::verify(p,&r),Err(Error::Stale));}
    }
    #[test]fn reject_dirty_unpublished_slot(){let mut s=Slot::new();let p=&mut s as *mut Slot;let r=record(p);unsafe{
        write_volatile(p.cast::<u64>().add(CAPACITY-2),1);assert_eq!(Slot::publish(p,&r),Err(Error::Occupied));
        assert_eq!(read_volatile(p.cast::<u64>()),0);assert_eq!(read_volatile(p.cast::<u64>().add(CAPACITY-1)),0);
    }}
}
