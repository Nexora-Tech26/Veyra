//! Build a detached, kernel-owned AMD64 hierarchy using only validated
//! image-owned arena frames. Never dereference a physical link or write CR3.
use crate::{arena::{Arena,Span,CAPACITY,PAGE,WORDS},pte::{self,Format,Leaf,DevicePlan,Digest}};

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {
    ArenaBase, ArenaNotEmpty, Limit, Address(u64), Levels(u8), Exhausted,
    Entry(pte::Error), Duplicate(u64), InvalidLink{frame:usize,slot:usize},
    InvalidLeaf{frame:usize,slot:usize}, UnexpectedWord{frame:usize,slot:usize},
    ParentCount(usize), Readback(u64), Counts, ActiveRootChanged,
    DeviceAlreadyMapped, DeviceRange(u64),
}
impl From<pte::Error> for Error {fn from(e:pte::Error)->Self{Self::Entry(e)}}
#[derive(Clone,Copy,Debug)]
pub struct Summary {
    pub frames:usize,pub links:usize,pub leaves:usize,pub unused:usize,
    pub levels:[usize;5],pub digest:u64,pub devices:usize,
}

pub struct Builder<'a> {
    arena:&'a mut Arena,span:Span,format:Format,depth:u8,limit:usize,used:usize,
    level:[u8;CAPACITY],device:Option<DevicePlan>,
}
impl<'a> Builder<'a> {
    pub fn new(arena:&'a mut Arena,span:Span,format:Format,depth:u8,limit:usize)->Result<Self,Error> {
        if depth!=4&&depth!=5{return Err(Error::Levels(depth));}
        if limit==0||limit>CAPACITY{return Err(Error::Limit);}
        if arena as *mut Arena as u64!=span.base(){return Err(Error::ArenaBase);}
        if arena.verify_empty().is_err(){return Err(Error::ArenaNotEmpty);}
        for pa in span.frames(){format.encode_table(pa)?;}
        let mut b=Self{arena,span,format,depth,limit,used:0,level:[0;CAPACITY],device:None};
        b.allocate(depth)?;
        Ok(b)
    }
    pub fn root(&self)->u64 {self.span.base()}
    fn check_va(&self,va:u64)->Result<(),Error>{
        // This image builder recognizes only the lower canonical half,
        // zero is never mapped, and all leaves are exactly 4 KiB.
        if va==0||va%PAGE!=0||va>=1u64<<(if self.depth==5 {56}else{47}){
            return Err(Error::Address(va));
        }
        Ok(())
    }
    fn slot(va:u64,level:u8)->usize {((va>>(12+9*(level-1)))&511) as usize}
    fn address(&self,frame:usize)->u64 {self.span.base()+frame as u64*PAGE}
    fn allocate(&mut self,level:u8)->Result<usize,Error>{
        if self.used>=self.limit{return Err(Error::Exhausted);}
        let frame=self.used;
        // Don't advance allocation if any slot was unexpectedly written.
        for slot in 0..WORDS{
            if self.arena.read_word(frame,slot)!=0{return Err(Error::UnexpectedWord{frame,slot});}
        }
        self.level[frame]=level;
        self.used+=1;
        Ok(frame)
    }
    fn child(&self,frame:usize,slot:usize,word:u64)->Result<usize,Error>{
        let bad=Error::InvalidLink{frame,slot};
        let address=self.format.decode_table(word).map_err(|_|bad)?;
        if address<self.span.base()||address>=self.span.end(){return Err(bad);}
        let child=((address-self.span.base())/PAGE) as usize;
        if child<=frame||child>=self.used||self.level[frame]<2||self.level[child]!=self.level[frame]-1{
            return Err(bad);
        }
        Ok(child)
    }
    pub fn map_identity(&mut self,va:u64,permissions:u64)->Result<(),Error>{
        self.check_va(va)?;
        if self.device.is_some_and(|p|p.contains(va)){return Err(Error::Duplicate(va));}
        let leaf=self.format.encode_leaf(va,permissions)?;
        self.insert_word(va,leaf)
    }
    fn insert_word(&mut self,va:u64,leaf:u64)->Result<(),Error>{
        let mut frame=0;
        for level in (2..=self.depth).rev(){
            let slot=Self::slot(va,level);
            let word=self.arena.read_word(frame,slot);
            let child=if word==0{
                let child=self.allocate(level-1)?;
                let word=self.format.encode_table(self.address(child))?;
                self.arena.write_word(frame,slot,word);
                child
            }else{self.child(frame,slot,word)?};
            frame=child;
        }
        let slot=Self::slot(va,1);
        if self.arena.read_word(frame,slot)!=0{return Err(Error::Duplicate(va));}
        self.arena.write_word(frame,slot,leaf);
        Ok(())
    }
    pub fn backing(&self)->&Arena{self.arena}
    // Check ALL pages and required distinct table prefixes before writing
    // any device word. Existing links remain bounded by the current arena.
    // In particular capacity exhaustion and duplicate leaves are atomic.
    pub fn append_device(&mut self,p:DevicePlan,pat:bool)->Result<usize,Error>{
        p.validate(self.format,self.depth,pat)?;
        if self.device.is_some(){return Err(Error::DeviceAlreadyMapped);}
        let mut missing=[u64::MAX;5];
        let mut needed=0usize;
        for va in (p.start()..p.end()).step_by(PAGE as usize){
            self.check_va(va)?;
            self.format.encode_device(va,p.selector(),pat)?;
            let mut frame=Some(0usize);
            for level in (2..=self.depth).rev(){
                let slot=Self::slot(va,level);
                frame=match frame{
                    Some(f)=>{
                        let word=self.arena.read_word(f,slot);
                        if word==0{None}else{Some(self.child(f,slot,word)?)}
                    },
                    None=>None,
                };
                if frame.is_none(){
                    let prefix=va>>(12+9*(level-1));
                    let index=usize::from(level-2);
                    if missing[index]!=prefix{
                        missing[index]=prefix;
                        needed+=1;
                    }
                }
            }
            if let Some(f)=frame{
                if self.arena.read_word(f,Self::slot(va,1))!=0{return Err(Error::Duplicate(va));}
            }
        }
        if needed>self.limit-self.used{return Err(Error::Exhausted);}
        // Ensure all prospective frames are still untouched before any
        // changes, not merely when allocation reaches the last frame.
        for f in self.used..self.used+needed{
            for slot in 0..WORDS{
                if self.arena.read_word(f,slot)!=0{return Err(Error::UnexpectedWord{frame:f,slot});}
            }
        }
        let before=self.used;
        for va in (p.start()..p.end()).step_by(PAGE as usize){
            let word=self.format.encode_device(va,p.selector(),pat)?;
            self.insert_word(va,word)?;
        }
        if self.used-before!=needed{return Err(Error::Counts);}
        self.device=Some(p);
        Ok(needed)
    }
    pub fn device_word(&self,va:u64,pat:bool)->Result<u64,Error>{
        let p=self.device.filter(|p|p.contains(va)).ok_or(Error::DeviceRange(va))?;
        let (f,slot)=self.leaf_slot(va)?.ok_or(Error::Readback(va))?;
        let word=self.arena.read_word(f,slot);
        self.format.verify_device(word,va,p.selector(),pat)?;
        Ok(word)
    }
    fn leaf_slot(&self,va:u64)->Result<Option<(usize,usize)>,Error>{
        self.check_va(va)?;
        let mut frame=0;
        for level in (2..=self.depth).rev(){
            let slot=Self::slot(va,level);
            let word=self.arena.read_word(frame,slot);
            if word==0{return Ok(None);}
            frame=self.child(frame,slot,word)?;
        }
        Ok(Some((frame,Self::slot(va,1))))
    }
    pub fn lookup(&self,va:u64)->Result<Option<Leaf>,Error>{
        if self.device.is_some_and(|p|p.contains(va)){return Err(Error::DeviceRange(va));}
        let Some((frame,slot))=self.leaf_slot(va)? else{return Ok(None);};
        let word=self.arena.read_word(frame,slot);
        if word==0{return Ok(None);}
        self.format.decode_leaf(word).map(Some).map_err(|_|Error::InvalidLeaf{frame,slot})
    }
    #[cfg(any(feature="test-guard-neighbor",feature="test-recovery-stack-top"))]
    pub fn inject_guard_remove(&mut self,va:u64)->Result<u64,Error>{
        let (f,slot)=self.leaf_slot(va)?.ok_or(Error::Readback(va))?;
        let word=self.arena.read_word(f,slot);
        if self.format.encode_leaf(va,0x8000000000000003)?!=word{return Err(Error::Readback(va));}
        self.arena.write_word(f,slot,0);
        Ok(word)
    }
    // Read every backing slot, including unused frames. Check links against
    // the allocation prefix and recorded levels, and enforce one parent.
    pub fn summary(&self)->Result<Summary,Error>{
        let mut parents=[0u16;CAPACITY];
        let mut stats=Summary{frames:self.used,links:0,leaves:0,unused:CAPACITY-self.used,levels:[0;5],digest:0,devices:0};
        let mut digest=Digest::new();
        for frame in 0..CAPACITY{
            if frame<self.used{stats.levels[usize::from(self.level[frame]-1)]+=1;}
            for slot in 0..WORDS{
                let word=self.arena.read_word(frame,slot);
                digest.observe(self.address(frame)+slot as u64*8,word);
                if word==0{continue;}
                if frame>=self.used{return Err(Error::UnexpectedWord{frame,slot});}
                if self.level[frame]>1{
                    let child=self.child(frame,slot,word)?;
                    parents[child]=parents[child].checked_add(1).ok_or(Error::ParentCount(child))?;
                    stats.links+=1;
                }else{
                    let pa=word&0x000f_ffff_ffff_f000;
                    if let Some(p)=self.device.filter(|p|p.contains(pa)){
                        self.format.verify_device(word,pa,p.selector(),true)
                            .map_err(|_|Error::InvalidLeaf{frame,slot})?;
                        stats.devices+=1;
                    }else{
                        self.format.decode_leaf(word).map_err(|_|Error::InvalidLeaf{frame,slot})?;
                    }
                    stats.leaves+=1;
                }
            }
        }
        for (frame,&count) in parents[..self.used].iter().enumerate(){
            if count!=(if frame==0 {0}else{1}){return Err(Error::ParentCount(frame));}
        }
        if stats.devices as u64!=self.device.map_or(0,|p|p.pages()){return Err(Error::Counts);}
        stats.digest=digest.value();
        Ok(stats)
    }
    #[cfg(feature="test-audit-orphan")]
    pub fn inject_orphan(&mut self){self.arena.write_word(CAPACITY-1,WORDS-1,1);}
    #[cfg(any(test,feature="test-combined-cache",feature="test-combined-missing"))]
    pub fn inject_device(&mut self,va:u64,remove:bool)->Result<(u64,u64),Error>{
        let old=self.device_word(va,true)?;
        let (frame,slot)=self.leaf_slot(va)?.ok_or(Error::Readback(va))?;
        let word=if remove{0}else{old^8};
        self.arena.write_word(frame,slot,word);
        Ok((old,word))
    }
    #[cfg(any(test,feature="test-fresh-alias"))]
    pub fn inject_alias(&mut self,va:u64)->Result<(),Error>{
        let old=self.lookup(va)?.ok_or(Error::Readback(va))?;
        let (frame,slot)=self.leaf_slot(va)?.ok_or(Error::Readback(va))?;
        let pa=old.physical.checked_add(PAGE).ok_or(Error::Address(va))?;
        let word=self.format.encode_leaf(pa,old.permissions)?;
        self.arena.write_word(frame,slot,word);
        Ok(())
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    const RX:u64=1;
    const RW:u64=(1<<63)|3;
    const RO:u64=(1<<63)|1;
    fn format()->Format {Format::new(52,true,true).unwrap()}
    fn span(a:&Arena)->Span {Span::new(a as *const Arena as u64).unwrap()}
    #[test] fn builds_shared_4_level_paths_and_leaves(){
        let mut a=Arena::new();let s=span(&a);
        let mut b=Builder::new(&mut a,s,format(),4,CAPACITY).unwrap();
        for (va,p) in [(0x1000,RX),(0x2000,RO),(0x1ff000,RW),(0x200000,RW),(0x40000000,RX)]{
            b.map_identity(va,p).unwrap();
            assert_eq!(b.lookup(va),Ok(Some(Leaf{physical:va,permissions:p})));
        }
        assert_eq!(b.lookup(0x3000),Ok(None));
        let v=b.summary().unwrap();
        assert_eq!(v.levels,[3,2,1,1,0]);
        assert_eq!((v.frames,v.links,v.leaves,v.unused),(7,6,5,57));
        assert_eq!(b.root(),s.base());
        assert_eq!(b.map_identity(0x1000,RW),Err(Error::Duplicate(0x1000)));
        assert_eq!(b.summary().unwrap().digest,v.digest);
    }
    #[test] fn supports_five_levels_and_rejects_noncanonical(){
        let mut a=Arena::new();let s=span(&a);
        let mut b=Builder::new(&mut a,s,format(),5,CAPACITY).unwrap();
        for va in [0x1000,1<<48]{
            b.map_identity(va,RW).unwrap();
            assert_eq!(b.lookup(va).unwrap().unwrap().physical,va);
        }
        assert_eq!(b.summary().unwrap().levels,[2,2,2,2,1]);
        for va in [0,1,1<<56,0xffff_8000_0000_0000]{
            assert_eq!(b.map_identity(va,RX),Err(Error::Address(va)));
        }
    }
    #[test] fn exhaustion_never_writes_outside_prefix(){
        let mut a=Arena::new();let s=span(&a);
        let mut b=Builder::new(&mut a,s,format(),4,1).unwrap();
        let before=b.summary().unwrap().digest;
        assert_eq!(b.map_identity(0x1000,RW),Err(Error::Exhausted));
        assert_eq!(b.summary().unwrap().digest,before);
        assert_eq!(b.lookup(0x1000),Ok(None));
    }
    #[test] fn rejects_invalid_root_link_and_outside_arena(){
        let mut a=Arena::new();let s=span(&a);
        let mut b=Builder::new(&mut a,s,format(),4,CAPACITY).unwrap();
        b.map_identity(0x1000,RW).unwrap();
        let word=b.arena.read_word(0,0);
        for bad in [word|128,s.end()|3,s.base()|3] {
            b.arena.write_word(0,0,bad);
            assert_eq!(b.lookup(0x1000),Err(Error::InvalidLink{frame:0,slot:0}));
        }
        b.arena.write_word(0,0,word);
        assert!(b.summary().is_ok());
        b.arena.write_word(CAPACITY-1,WORDS-1,1);
        assert!(matches!(b.summary(),Err(Error::UnexpectedWord{..})));
    }
    #[test] fn reports_actual_alias_and_rejects_nonempty_arena(){
        let mut a=Arena::new();let s=span(&a);
        {
            let mut b=Builder::new(&mut a,s,format(),4,CAPACITY).unwrap();
            b.map_identity(0x1000,RO).unwrap();
            b.inject_alias(0x1000).unwrap();
            assert_eq!(b.lookup(0x1000),Ok(Some(Leaf{physical:0x2000,permissions:RO})));
        }
        assert!(matches!(Builder::new(&mut a,s,format(),4,CAPACITY),Err(Error::ArenaNotEmpty)));
    }
    #[test] fn appends_typed_devices_and_keeps_old_mapping(){
        for depth in [4,5]{
            let mut a=Arena::new();let s=span(&a);
            let mut b=Builder::new(&mut a,s,format(),depth,CAPACITY).unwrap();
            b.map_identity(0x1000,RX).unwrap();
            let before=b.summary().unwrap();
            let p=DevicePlan::new(format(),depth,0x1ff000,0x203000,7,0,true).unwrap();
            assert_eq!(b.append_device(p,true),Ok(1));
            let after=b.summary().unwrap();
            assert_eq!((after.frames,after.leaves,after.devices),(before.frames+1,5,4));
            assert_eq!(b.lookup(0x1000),Ok(Some(Leaf{physical:0x1000,permissions:RX})));
            assert_eq!(b.lookup(p.start()),Err(Error::DeviceRange(p.start())));
            for va in (p.start()..p.end()).step_by(PAGE as usize){
                assert_eq!(b.device_word(va,true),format().encode_device(va,7,true).map_err(Error::Entry));
            }
            assert_eq!(b.append_device(p,true),Err(Error::DeviceAlreadyMapped));
            assert_eq!(b.map_identity(p.start(),RW),Err(Error::Duplicate(p.start())));
        }
    }
    #[test] fn preflight_capacity_and_final_duplicate_do_not_write(){
        let mut a=Arena::new();let s=span(&a);
        let mut b=Builder::new(&mut a,s,format(),4,4).unwrap();
        b.map_identity(0x1000,RX).unwrap();
        let old=b.summary().unwrap().digest;
        let p=DevicePlan::new(format(),4,0x1ff000,0x201000,0,0,true).unwrap();
        assert_eq!(b.append_device(p,true),Err(Error::Exhausted));
        assert_eq!(b.summary().unwrap().digest,old);
        assert_eq!(b.lookup(0x1ff000),Ok(None));
        let p=DevicePlan::new(format(),4,0x1000,0x2000,0,0,true).unwrap();
        assert_eq!(b.append_device(p,true),Err(Error::Duplicate(0x1000)));
        assert_eq!(b.summary().unwrap().digest,old);
        b.map_identity(0x3000,RW).unwrap();
        let old=b.summary().unwrap().digest;
        let p=DevicePlan::new(format(),4,0x2000,0x4000,0,0,true).unwrap();
        assert_eq!(b.append_device(p,true),Err(Error::Duplicate(0x3000)));
        assert_eq!(b.summary().unwrap().digest,old);
        assert_eq!(b.lookup(0x2000),Ok(None));
    }
    #[test] fn dirty_future_frame_rejects_before_any_leaf_write(){
        let mut a=Arena::new();let s=span(&a);
        let mut b=Builder::new(&mut a,s,format(),4,CAPACITY).unwrap();
        b.map_identity(0x1000,RX).unwrap();
        b.arena.write_word(4,511,1);
        let p=DevicePlan::new(format(),4,0x1ff000,0x201000,0,0,true).unwrap();
        assert_eq!(b.append_device(p,true),Err(Error::UnexpectedWord{frame:4,slot:511}));
        assert_eq!(b.lookup(0x1ff000),Ok(None));
    }
    #[test] fn rejects_multiple_parents(){
        let mut a=Arena::new();let s=span(&a);
        let mut b=Builder::new(&mut a,s,format(),4,CAPACITY).unwrap();
        b.map_identity(0x1000,RX).unwrap();
        let word=b.arena.read_word(0,0);
        b.arena.write_word(0,1,word);
        assert_eq!(b.summary().unwrap_err(),Error::ParentCount(1));
    }
}
