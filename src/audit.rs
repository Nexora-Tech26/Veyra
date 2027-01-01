//! Independent, read-only census of a detached page-table arena.
//! Inputs are raw entries, root, hardware format and the protection plan;
//! never consume the builder's frame allocation metadata or walk methods.
use crate::{arena::{Arena,Span,CAPACITY,PAGE,WORDS},protect::{Policy,Range},pte::{Format,Digest,DevicePlan}};

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {
    ArenaBase, Root, Depth(u8), Plan(u64), PhysicalWidth(u64),
    UpperHalf{frame:usize,slot:usize}, InvalidLink{frame:usize,slot:usize},
    Revisited(usize), EmptyTable(usize), InvalidLeaf(u64),
    UnexpectedMapping(u64), Alias{va:u64,pa:u64}, Policy(u64),
    Orphan{frame:usize,slot:usize}, Missing{expected:u64,actual:u64},
    Counts, ActiveRootChanged, DevicePlan(u64), DevicePolicy(u64),
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct Summary {
    pub frames:usize,pub links:usize,pub leaves:u64,pub unused:usize,
    pub levels:[usize;5],pub rx:u64,pub ro:u64,pub rw:u64,pub absent:u64,
    pub zero_slots:usize,pub present_digest:u64,pub arena_digest:u64,
    pub devices:u64,pub device_digest:u64,
}
struct Census<'a> {
    arena:&'a Arena,span:Span,format:Format,plan:&'a [Range],
    seen:u64,stats:Summary,leaves:Digest,device:Option<DevicePlan>,device_words:Digest,pat:bool,
}
fn address_limit(depth:u8)->Result<u64,Error>{
    match depth {4=>Ok(1<<47),5=>Ok(1<<56),_=>Err(Error::Depth(depth))}
}
fn plan_counts(plan:&[Range],limit:u64)->Result<(u64,u64),Error>{
    let mut next=plan.first().ok_or(Error::Plan(0))?.start;
    let mut present=0;
    let mut absent=0;
    for r in plan{
        if r.start==0||r.start!=next||r.start>=r.end||r.start%PAGE!=0||r.end%PAGE!=0||r.end>limit{
            return Err(Error::Plan(r.start));
        }
        let count=(r.end-r.start)/PAGE;
        if r.policy==Policy::Unmapped{absent+=count;}else{present+=count;}
        next=r.end;
    }
    Ok((present,absent))
}
impl<'a> Census<'a>{
    fn walk(&mut self,frame:usize,level:u8,prefix:u64,is_root:bool)->Result<(),Error>{
        let bit=1u64<<frame;
        if self.seen&bit!=0{return Err(Error::Revisited(frame));}
        self.seen|=bit;
        self.stats.frames+=1;
        self.stats.levels[usize::from(level-1)]+=1;
        let mut occupied=0;
        for slot in 0..WORDS{
            let word=self.arena.read_word(frame,slot);
            if word==0{continue;}
            occupied+=1;
            // Deliberately support only lower-canonical addresses. Check
            // before forming the prefix; never silently strip the sign bit.
            if is_root&&slot>=WORDS/2{return Err(Error::UpperHalf{frame,slot});}
            let va=prefix|((slot as u64)<<(12+9*(level-1)));
            if level==1{
                // Classify by reconstructed virtual address, NOT physical
                // address, raw flags or builder metadata. This also handles
                // selector 0, whose encoding can match an image RW leaf.
                if let Some(p)=self.device.filter(|p|p.contains(va)){
                    let got=self.format.decode_device(word,self.pat).map_err(|_|Error::DevicePolicy(va))?;
                    if got.physical!=va{return Err(Error::Alias{va,pa:got.physical});}
                    if got.selector!=p.selector(){return Err(Error::DevicePolicy(va));}
                    self.stats.devices+=1;
                    self.stats.leaves+=1;
                    self.leaves.observe(va,word);
                    self.device_words.observe(va,word);
                    continue;
                }
                let got=self.format.decode_leaf(word).map_err(|_|Error::InvalidLeaf(va))?;
                let want=self.plan.iter().find(|r|r.start<=va&&va<r.end)
                    .map(|r|r.policy).filter(|p|*p!=Policy::Unmapped)
                    .ok_or(Error::UnexpectedMapping(va))?;
                if got.physical!=va{return Err(Error::Alias{va,pa:got.physical});}
                if got.permissions!=want.leaf_permissions(){return Err(Error::Policy(va));}
                match want{
                    Policy::ReadExecute=>self.stats.rx+=1,
                    Policy::ReadOnly=>self.stats.ro+=1,
                    Policy::ReadWrite=>self.stats.rw+=1,
                    Policy::Unmapped=>return Err(Error::UnexpectedMapping(va)),
                }
                self.stats.leaves+=1;
                self.leaves.observe(va,word);
            }else{
                let bad=Error::InvalidLink{frame,slot};
                let addr=self.format.decode_table(word).map_err(|_|bad)?;
                if addr<self.span.base()||addr>=self.span.end(){return Err(bad);}
                // The strict decoder guarantees alignment. Index the raw
                // arena, never the physical address from an untrusted PTE.
                let child=((addr-self.span.base())/PAGE) as usize;
                self.stats.links+=1;
                self.walk(child,level-1,va,false)?;
            }
        }
        if occupied==0&&!is_root{return Err(Error::EmptyTable(frame));}
        Ok(())
    }
}
pub fn inspect(arena:&Arena,span:Span,root:u64,format:Format,depth:u8,plan:&[Range])->Result<Summary,Error>{
    inspect_with_device(arena,span,root,format,depth,plan,None,false)
}
pub fn inspect_with_device(arena:&Arena,span:Span,root:u64,format:Format,depth:u8,plan:&[Range],
    device:Option<DevicePlan>,pat:bool)->Result<Summary,Error>{
    let limit=address_limit(depth)?;
    if arena as *const Arena as u64!=span.base(){return Err(Error::ArenaBase);}
    if root!=span.base(){return Err(Error::Root);}
    for pa in span.frames(){format.encode_table(pa).map_err(|_|Error::PhysicalWidth(pa))?;}
    let (image_expected,absent)=plan_counts(plan,limit)?;
    let device_expected=if let Some(p)=device{
        p.validate(format,depth,pat).map_err(|_|Error::DevicePlan(p.start()))?;
        for r in plan{
            if p.start()<r.end&&r.start<p.end(){return Err(Error::DevicePlan(p.start()));}
        }
        p.pages()
    }else{0};
    let expected=image_expected.checked_add(device_expected).ok_or(Error::Counts)?;
    let mut c=Census{arena,span,format,plan,seen:0,stats:Summary::default(),leaves:Digest::new(),device,device_words:Digest::new(),pat};
    c.walk(0,depth,0,true)?;
    let mut digest=Digest::new();
    for frame in 0..CAPACITY{
        let reached=c.seen&(1u64<<frame)!=0;
        for slot in 0..WORDS{
            let word=arena.read_word(frame,slot);
            if word==0{c.stats.zero_slots+=1;}
            else if !reached{return Err(Error::Orphan{frame,slot});}
            digest.observe(span.base()+frame as u64*PAGE+slot as u64*8,word);
        }
    }
    // Each observed leaf is a distinct reconstructed VA, is in the
    // validated plan, and has exactly its planned PA and permissions.
    // Equality of cardinalities therefore proves no planned present page
    // is missing, and no unmapped page or outside mapping is present.
    if expected!=c.stats.leaves{return Err(Error::Missing{expected,actual:c.stats.leaves});}
    if c.stats.links+1!=c.stats.frames||c.stats.frames!=c.seen.count_ones() as usize||
        c.stats.rx+c.stats.ro+c.stats.rw!=image_expected||c.stats.devices!=device_expected||
        c.stats.zero_slots+c.stats.links+c.stats.leaves as usize!=CAPACITY*WORDS{
        return Err(Error::Counts);
    }
    c.stats.unused=CAPACITY-c.stats.frames;
    c.stats.absent=absent;
    c.stats.present_digest=c.leaves.value();
    c.stats.device_digest=c.device_words.value();
    c.stats.arena_digest=digest.value();
    Ok(c.stats)
}

#[cfg(test)]
mod tests{
    use super::*;
    fn fmt()->Format {Format::new(52,true,true).unwrap()}
    fn span(a:&Arena)->Span {Span::new(a as *const Arena as u64).unwrap()}
    fn range(start:u64,end:u64,policy:Policy)->Range{Range{start,end,policy}}
    // Intentionally use non-contiguous frame indices and reverse frame
    // ordering, showing the independent audit has no allocation metadata.
    fn chain(a:&mut Arena,s:Span,depth:u8,va:u64)->usize{
        let children=[7,63,11,5];
        let mut frame=0;
        for (i,level) in (2..=depth).rev().enumerate(){
            let slot=((va>>(12+9*(level-1)))&511) as usize;
            let child=children[i];
            a.write_word(frame,slot,fmt().encode_table(s.base()+child as u64*PAGE).unwrap());
            frame=child;
        }
        frame
    }
    #[test] fn sparse_four_level_coverage_and_roles(){
        let mut a=Arena::new();let s=span(&a);
        let frame=chain(&mut a,s,4,0x1000);
        let plan=[range(0x1000,0x2000,Policy::ReadExecute),range(0x2000,0x3000,Policy::Unmapped),range(0x3000,0x4000,Policy::ReadWrite)];
        let w1=fmt().encode_leaf(0x1000,1).unwrap();
        let w3=fmt().encode_leaf(0x3000,Policy::ReadWrite.leaf_permissions()).unwrap();
        a.write_word(frame,1,w1);a.write_word(frame,3,w3);
        let c=inspect(&a,s,s.base(),fmt(),4,&plan).unwrap();
        assert_eq!((c.frames,c.links,c.leaves,c.unused,c.absent),(4,3,2,60,1));
        assert_eq!(c.levels,[1,1,1,1,0]);
        assert_eq!((c.rx,c.ro,c.rw,c.zero_slots),(1,0,1,32763));
        let mut d=Digest::new();d.observe(0x1000,w1);d.observe(0x3000,w3);
        assert_eq!(c.present_digest,d.value());
    }
    #[test] fn reconstructs_five_level_high_lower_half(){
        let mut a=Arena::new();let s=span(&a);
        let va=1u64<<48;
        let frame=chain(&mut a,s,5,va);
        a.write_word(frame,0,fmt().encode_leaf(va,Policy::ReadOnly.leaf_permissions()).unwrap());
        let plan=[range(va,va+PAGE,Policy::ReadOnly)];
        let c=inspect(&a,s,s.base(),fmt(),5,&plan).unwrap();
        assert_eq!(c.levels,[1,1,1,1,1]);assert_eq!(c.ro,1);
        assert_eq!(inspect(&a,s,s.base(),fmt(),4,&plan),Err(Error::Plan(va)));
    }
    #[test] fn detects_extra_gap_alias_wrong_policy_and_missing(){
        let mut a=Arena::new();let s=span(&a);
        let f=chain(&mut a,s,4,0x1000);
        let plan=[range(0x1000,0x2000,Policy::ReadExecute),range(0x2000,0x3000,Policy::Unmapped),range(0x3000,0x4000,Policy::ReadExecute)];
        a.write_word(f,1,0x1001);a.write_word(f,3,0x3001);
        a.write_word(f,2,0x2001);
        assert_eq!(inspect(&a,s,s.base(),fmt(),4,&plan),Err(Error::UnexpectedMapping(0x2000)));
        a.write_word(f,2,0);a.write_word(f,4,0x4001);
        assert_eq!(inspect(&a,s,s.base(),fmt(),4,&plan),Err(Error::UnexpectedMapping(0x4000)));
        a.write_word(f,4,0);a.write_word(f,1,0x2001);
        assert_eq!(inspect(&a,s,s.base(),fmt(),4,&plan),Err(Error::Alias{va:0x1000,pa:0x2000}));
        a.write_word(f,1,0x1000|Policy::ReadOnly.leaf_permissions());
        assert_eq!(inspect(&a,s,s.base(),fmt(),4,&plan),Err(Error::Policy(0x1000)));
        a.write_word(f,1,0x1000|5);
        assert_eq!(inspect(&a,s,s.base(),fmt(),4,&plan),Err(Error::InvalidLeaf(0x1000)));
        a.write_word(f,1,0);
        assert_eq!(inspect(&a,s,s.base(),fmt(),4,&plan),Err(Error::Missing{expected:2,actual:1}));
    }
    #[test] fn detects_orphan_cycle_empty_and_bad_links(){
        let mut a=Arena::new();let s=span(&a);
        let f=chain(&mut a,s,4,0x1000);
        let plan=[range(0x1000,0x2000,Policy::ReadExecute)];
        a.write_word(f,1,0x1001);
        a.write_word(62,511,1);
        assert_eq!(inspect(&a,s,s.base(),fmt(),4,&plan),Err(Error::Orphan{frame:62,slot:511}));
        a.write_word(62,511,0);
        let root_link=a.read_word(0,0);
        a.write_word(0,1,root_link);
        assert_eq!(inspect(&a,s,s.base(),fmt(),4,&plan),Err(Error::Revisited(7)));
        a.write_word(0,1,0);a.write_word(0,0,s.base()|3);
        assert_eq!(inspect(&a,s,s.base(),fmt(),4,&plan),Err(Error::Revisited(0)));
        a.write_word(0,0,s.end()|3);
        assert_eq!(inspect(&a,s,s.base(),fmt(),4,&plan),Err(Error::InvalidLink{frame:0,slot:0}));
        a.write_word(0,0,root_link|128);
        assert_eq!(inspect(&a,s,s.base(),fmt(),4,&plan),Err(Error::InvalidLink{frame:0,slot:0}));
        a.write_word(0,0,root_link);a.write_word(0,256,root_link);
        assert_eq!(inspect(&a,s,s.base(),fmt(),4,&plan),Err(Error::UpperHalf{frame:0,slot:256}));
        a.write_word(0,256,0);a.write_word(f,1,0);
        assert_eq!(inspect(&a,s,s.base(),fmt(),4,&plan),Err(Error::EmptyTable(f)));
    }
    #[test] fn independent_mixed_device_census_and_rejects_mutations(){
        let mut a=Arena::new();let s=span(&a);
        let f=chain(&mut a,s,4,0x1000);
        let plan=[range(0x1000,0x2000,Policy::ReadExecute),range(0x2000,0x3000,Policy::Unmapped)];
        let dev=DevicePlan::new(fmt(),4,0x4000,0x6000,7,0,true).unwrap();
        let d4=fmt().encode_device(0x4000,7,true).unwrap();
        let d5=fmt().encode_device(0x5000,7,true).unwrap();
        a.write_word(f,1,0x1001);a.write_word(f,4,d4);a.write_word(f,5,d5);
        let c=inspect_with_device(&a,s,s.base(),fmt(),4,&plan,Some(dev),true).unwrap();
        assert_eq!((c.rx,c.ro,c.rw,c.devices,c.leaves,c.absent),(1,0,0,2,3,1));
        let mut d=Digest::new();d.observe(0x4000,d4);d.observe(0x5000,d5);
        assert_eq!(c.device_digest,d.value());
        assert_eq!(inspect_with_device(&a,s,s.base(),fmt(),4,&plan,Some(dev),false),Err(Error::DevicePlan(0x4000)));
        a.write_word(f,5,d5^8);
        assert_eq!(inspect_with_device(&a,s,s.base(),fmt(),4,&plan,Some(dev),true),Err(Error::DevicePolicy(0x5000)));
        a.write_word(f,5,d4);
        assert_eq!(inspect_with_device(&a,s,s.base(),fmt(),4,&plan,Some(dev),true),Err(Error::Alias{va:0x5000,pa:0x4000}));
        a.write_word(f,5,0);
        assert_eq!(inspect_with_device(&a,s,s.base(),fmt(),4,&plan,Some(dev),true),Err(Error::Missing{expected:3,actual:2}));
        let overlap=DevicePlan::new(fmt(),4,0x2000,0x4000,0,0,true).unwrap();
        assert_eq!(inspect_with_device(&a,s,s.base(),fmt(),4,&plan,Some(overlap),true),Err(Error::DevicePlan(0x2000)));
    }
    #[test] fn selector_zero_is_recognized_by_va_not_flags(){
        let mut a=Arena::new();let s=span(&a);
        let f=chain(&mut a,s,4,0x1000);
        let plan=[range(0x1000,0x2000,Policy::ReadWrite)];
        let dev=DevicePlan::new(fmt(),4,0x3000,0x4000,0,0,true).unwrap();
        a.write_word(f,1,fmt().encode_leaf(0x1000,Policy::ReadWrite.leaf_permissions()).unwrap());
        a.write_word(f,3,fmt().encode_device(0x3000,0,true).unwrap());
        let c=inspect_with_device(&a,s,s.base(),fmt(),4,&plan,Some(dev),true).unwrap();
        assert_eq!((c.rw,c.devices,c.leaves),(1,1,2));
        assert_eq!(inspect(&a,s,s.base(),fmt(),4,&plan),Err(Error::UnexpectedMapping(0x3000)));
    }
    #[test] fn rejects_invalid_plan_and_root(){
        let a=Arena::new();let s=span(&a);
        let valid=[range(0x1000,0x2000,Policy::Unmapped)];
        assert_eq!(inspect(&a,s,s.base()+PAGE,fmt(),4,&valid),Err(Error::Root));
        assert_eq!(inspect(&a,s,s.base(),fmt(),3,&valid),Err(Error::Depth(3)));
        for plan in [range(0,0x1000,Policy::Unmapped),range(0x1001,0x2000,Policy::Unmapped),range(0x2000,0x1000,Policy::Unmapped)]{
            assert_eq!(inspect(&a,s,s.base(),fmt(),4,&[plan]),Err(Error::Plan(plan.start)));
        }
        let gap=[valid[0],range(0x3000,0x4000,Policy::ReadOnly)];
        assert_eq!(inspect(&a,s,s.base(),fmt(),4,&gap),Err(Error::Plan(0x3000)));
        let c=inspect(&a,s,s.base(),fmt(),4,&valid).unwrap();
        assert_eq!((c.frames,c.leaves,c.absent,c.zero_slots),(1,0,1,32768));
    }
}
