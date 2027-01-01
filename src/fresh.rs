//! Build a detached, kernel-owned AMD64 hierarchy using only validated
//! image-owned arena frames. Never dereference a physical link or write CR3.
use crate::{arena::{Arena,Span,CAPACITY,PAGE,WORDS},pte::{self,Format,Leaf,Digest}};

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {
    ArenaBase, ArenaNotEmpty, Limit, Address(u64), Levels(u8), Exhausted,
    Entry(pte::Error), Duplicate(u64), InvalidLink{frame:usize,slot:usize},
    InvalidLeaf{frame:usize,slot:usize}, UnexpectedWord{frame:usize,slot:usize},
    ParentCount(usize), Readback(u64), Counts, ActiveRootChanged,
}
impl From<pte::Error> for Error {fn from(e:pte::Error)->Self{Self::Entry(e)}}
#[derive(Clone,Copy,Debug)]
pub struct Summary {
    pub frames:usize,pub links:usize,pub leaves:usize,pub unused:usize,
    pub levels:[usize;5],pub digest:u64,
}

pub struct Builder<'a> {
    arena:&'a mut Arena,span:Span,format:Format,depth:u8,limit:usize,used:usize,
    level:[u8;CAPACITY],
}
impl<'a> Builder<'a> {
    pub fn new(arena:&'a mut Arena,span:Span,format:Format,depth:u8,limit:usize)->Result<Self,Error> {
        if depth!=4&&depth!=5{return Err(Error::Levels(depth));}
        if limit==0||limit>CAPACITY{return Err(Error::Limit);}
        if arena as *mut Arena as u64!=span.base(){return Err(Error::ArenaBase);}
        if arena.verify_empty().is_err(){return Err(Error::ArenaNotEmpty);}
        for pa in span.frames(){format.encode_table(pa)?;}
        let mut b=Self{arena,span,format,depth,limit,used:0,level:[0;CAPACITY]};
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
        let leaf=self.format.encode_leaf(va,permissions)?;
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
        let Some((frame,slot))=self.leaf_slot(va)? else{return Ok(None);};
        let word=self.arena.read_word(frame,slot);
        if word==0{return Ok(None);}
        self.format.decode_leaf(word).map(Some).map_err(|_|Error::InvalidLeaf{frame,slot})
    }
    // Read every backing slot, including unused frames. Check links against
    // the allocation prefix and recorded levels, and enforce one parent.
    pub fn summary(&self)->Result<Summary,Error>{
        let mut parents=[0u16;CAPACITY];
        let mut stats=Summary{frames:self.used,links:0,leaves:0,unused:CAPACITY-self.used,levels:[0;5],digest:0};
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
                    self.format.decode_leaf(word).map_err(|_|Error::InvalidLeaf{frame,slot})?;
                    stats.leaves+=1;
                }
            }
        }
        for (frame,&count) in parents[..self.used].iter().enumerate(){
            if count!=(if frame==0 {0}else{1}){return Err(Error::ParentCount(frame));}
        }
        stats.digest=digest.value();
        Ok(stats)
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
    #[test] fn rejects_multiple_parents(){
        let mut a=Arena::new();let s=span(&a);
        let mut b=Builder::new(&mut a,s,format(),4,CAPACITY).unwrap();
        b.map_identity(0x1000,RX).unwrap();
        let word=b.arena.read_word(0,0);
        b.arena.write_word(0,1,word);
        assert_eq!(b.summary().unwrap_err(),Error::ParentCount(1));
    }
}
