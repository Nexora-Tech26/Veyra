//! Framebuffer mapping prerequisites. This inventory never forms a Device
//! pointer, alters a PTE, selects a new cache type, or changes CPU controls.
pub const PAGE:u64=4096;
// Conservative early-boot scan bound; enough for typical 4K framebuffers.
pub const MAX_PAGES:u64=16384;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {
    Range, OutsideAperture, Address(u64), TooLarge, ImageOverlap(u64),
    FreeOverlap(u64), TableOverlap(u64), MapLayout, DescriptorOverlap(u64),
    MemoryType{page:u64,kind:u32}, Protected{page:u64,attributes:u64},
    Missing(u64), Alias{va:u64,pa:u64}, LeafSize(u64), Access(u64),
    CacheSelector(u64), PatEntry{index:usize,value:u8}, ActiveRootChanged,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Span {pub base:u64,pub used_end:u64,pub aperture_end:u64,pub page_start:u64,pub page_end:u64}
fn overlaps(a:u64,b:u64,c:u64,d:u64)->bool {a<d&&c<b}
fn valid_pages(a:u64,b:u64)->bool {a<b&&a%PAGE==0&&b%PAGE==0}
impl Span {
    pub fn new(base:u64,used:u64,aperture:u64,physical_bits:u8,depth:u8)->Result<Self,Error>{
        if base==0||used==0||aperture<used||!(32..=52).contains(&physical_bits)||!matches!(depth,4|5){
            return Err(Error::Range);
        }
        let used_end=base.checked_add(used).ok_or(Error::Range)?;
        let aperture_end=base.checked_add(aperture).ok_or(Error::Range)?;
        let start=base&!(PAGE-1);
        let end=used_end.checked_add(PAGE-1).ok_or(Error::Range)?&!(PAGE-1);
        let limit=(1u64<<physical_bits).min(1u64<<(if depth==4{47}else{56}));
        if start==0||end>limit||aperture_end>limit{return Err(Error::Address(end));}
        // Never expose bytes before or after the retained GOP aperture.
        // An unaligned start or insufficient padding is not map-ready.
        if start<base||end>aperture_end{return Err(Error::OutsideAperture);}
        if (end-start)/PAGE>MAX_PAGES{return Err(Error::TooLarge);}
        Ok(Self{base,used_end,aperture_end,page_start:start,page_end:end})
    }
    pub fn pages(self)->u64{(self.page_end-self.page_start)/PAGE}
    pub fn check_image(self,start:u64,end:u64)->Result<(),Error>{
        if !valid_pages(start,end){return Err(Error::Range);}
        if overlaps(self.page_start,self.page_end,start,end){return Err(Error::ImageOverlap(start.max(self.page_start)));}
        Ok(())
    }
    pub fn check_free(self,ranges:impl IntoIterator<Item=(u64,u64)>)->Result<(),Error>{
        for (start,end) in ranges{
            if !valid_pages(start,end){return Err(Error::Range);}
            if overlaps(self.page_start,self.page_end,start,end){return Err(Error::FreeOverlap(start.max(self.page_start)));}
        }
        Ok(())
    }
    pub fn check_tables(self,frames:impl IntoIterator<Item=u64>)->Result<(),Error>{
        for frame in frames{
            if frame%PAGE!=0{return Err(Error::Range);}
            let end=frame.checked_add(PAGE).ok_or(Error::Range)?;
            if overlaps(self.page_start,self.page_end,frame,end){return Err(Error::TableOverlap(frame));}
        }
        Ok(())
    }
    // The production caller has validated the complete final UEFI map.
    // Accept only MMIO or reserved descriptors, plus unlisted pages
    // inside the trusted GOP aperture (common for PCI BARs). Record
    // unlisted distinctly; it is NOT evidence of a firmware MMIO type.
    pub fn classify(self,map:&[u8],stride:usize)->Result<Ownership,Error>{
        if map.is_empty()||stride<40||stride%8!=0||map.len()%stride!=0{return Err(Error::MapLayout);}
        let mut result=Ownership::default();
        for (i,d) in map.chunks_exact(stride).enumerate(){
            let (start,end)=descriptor(d)?;
            if !overlaps(self.page_start,self.page_end,start,end){continue;}
            let a=start.max(self.page_start);let b=end.min(self.page_end);
            // Do not double count overlapping descriptors, even when the
            // overall sum would fit due to gaps. Usually 0-2 matches.
            for prev in map[..i*stride].chunks_exact(stride){
                let (p,q)=descriptor(prev)?;
                if overlaps(a,b,p,q){return Err(Error::DescriptorOverlap(a.max(p)));}
            }
            let pages=(b-a)/PAGE;
            let kind=u32::from_le_bytes(d[..4].try_into().unwrap());
            let attr=u64::from_le_bytes(d[32..40].try_into().unwrap());
            match kind{
                0=>result.reserved+=pages,
                11=>result.mmio+=pages,
                _=>return Err(Error::MemoryType{page:a,kind}),
            }
            // WP, RP, RO, specific-purpose or runtime memory: do not
            // infer ordinary writable video storage from a conflicting map.
            if attr&((1u64<<63)|0x40000|0x20000|0x2000|0x1000)!=0{
                return Err(Error::Protected{page:a,attributes:attr});
            }
            result.cache_caps|=attr&0x1f;
        }
        result.unlisted=self.pages().checked_sub(result.mmio+result.reserved).ok_or(Error::MapLayout)?;
        Ok(result)
    }
    pub fn inspect(self,pat:Option<Pat>,mut lookup:impl FnMut(u64)->Option<Page>)->Result<Coverage,Error>{
        let mut s=Coverage::default();
        for va in (self.page_start..self.page_end).step_by(PAGE as usize){
            let m=lookup(va).ok_or(Error::Missing(va))?;
            if m.physical!=va{return Err(Error::Alias{va,pa:m.physical});}
            if !m.readable||!m.writable{return Err(Error::Access(va));}
            match m.size{
                4096=>s.leaf4k+=1,
                0x20_0000=>s.leaf2m+=1,
                0x4000_0000=>s.leaf1g+=1,
                _=>return Err(Error::LeafSize(va)),
            }
            if m.selector>=8||pat.is_none()&&m.selector>=4{return Err(Error::CacheSelector(va));}
            s.selectors[m.selector as usize]+=1;
            if let Some(p)=pat{s.pat_types|=1u8<<p.types[m.selector as usize];}
        }
        Ok(s)
    }
}
fn descriptor(d:&[u8])->Result<(u64,u64),Error>{
    let start=u64::from_le_bytes(d[8..16].try_into().unwrap());
    let pages=u64::from_le_bytes(d[24..32].try_into().unwrap());
    let end=pages.checked_mul(PAGE).and_then(|n|start.checked_add(n)).ok_or(Error::MapLayout)?;
    if !valid_pages(start,end){return Err(Error::MapLayout);}
    Ok((start,end))
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct Ownership {pub mmio:u64,pub reserved:u64,pub unlisted:u64,pub cache_caps:u64}
#[derive(Clone,Copy,Debug)]
pub struct Page {pub physical:u64,pub size:u64,pub readable:bool,pub writable:bool,pub selector:u8}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct Coverage {pub leaf4k:u64,pub leaf2m:u64,pub leaf1g:u64,pub selectors:[u64;8],pub pat_types:u8}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Pat {pub types:[u8;8]}
impl Pat {
    pub fn decode(raw:u64)->Result<Self,Error>{
        let types=raw.to_le_bytes();
        for (index,&value) in types.iter().enumerate(){
            if !matches!(value,0|1|4|5|6|7){return Err(Error::PatEntry{index,value});}
        }
        Ok(Self{types})
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn span()->Span{Span::new(0x80000000,8193,16384,40,4).unwrap()}
    fn desc(kind:u32,start:u64,pages:u64,attr:u64)->[u8;48]{
        let mut d=[0;48];
        d[..4].copy_from_slice(&kind.to_le_bytes());
        d[8..16].copy_from_slice(&start.to_le_bytes());
        d[24..32].copy_from_slice(&pages.to_le_bytes());
        d[32..40].copy_from_slice(&attr.to_le_bytes());d
    }
    fn good(va:u64)->Page{Page{physical:va,size:0x20_0000,readable:true,writable:true,selector:3}}
    #[test] fn exact_and_rounded_bounds(){
        let s=span();assert_eq!((s.base,s.used_end,s.aperture_end,s.page_start,s.page_end,s.pages()),
            (0x80000000,0x80002001,0x80004000,0x80000000,0x80003000,3));
        assert_eq!(Span::new(0x80000000,8193,8193,40,4),Err(Error::OutsideAperture));
        assert_eq!(Span::new(0x80000001,8192,16384,40,4),Err(Error::OutsideAperture));
        assert_eq!(Span::new(0x80000000,0,4096,40,4),Err(Error::Range));
        assert_eq!(Span::new(0x80000000,4097,4096,40,4),Err(Error::Range));
        assert_eq!(Span::new(0x80000000,(MAX_PAGES+1)*PAGE,(MAX_PAGES+1)*PAGE,40,4),Err(Error::TooLarge));
        assert!(matches!(Span::new((1<<40)-4096,8192,8192,40,4),Err(Error::Address(_))));
        assert_eq!(Span::new(u64::MAX-4095,4096,4096,52,5),Err(Error::Range));
    }
    #[test] fn rejects_all_reservation_collisions(){
        let s=span();let a=s.page_start;let b=s.page_end;
        assert_eq!(s.check_image(a-PAGE,a),Ok(()));
        assert_eq!(s.check_image(a-PAGE,a+PAGE),Err(Error::ImageOverlap(a)));
        assert_eq!(s.check_free([(a-PAGE,a),(b,b+PAGE)]),Ok(()));
        assert_eq!(s.check_free([(b-PAGE,b+PAGE)]),Err(Error::FreeOverlap(b-PAGE)));
        assert_eq!(s.check_tables([a-PAGE,b]),Ok(()));
        assert_eq!(s.check_tables([b-PAGE]),Err(Error::TableOverlap(b-PAGE)));
    }
    #[test] fn distinguishes_mmio_reserved_and_unlisted(){
        let s=span();let a=s.page_start;
        let m=[desc(0,a+2*PAGE,2,1),desc(7,0x1000,1,8),desc(11,a,1,2)].concat();
        assert_eq!(s.classify(&m,48),Ok(Ownership{mmio:1,reserved:1,unlisted:1,cache_caps:3}));
        assert_eq!(s.classify(&desc(7,0x1000,1,8),48),Ok(Ownership{unlisted:3,..Ownership::default()}));
    }
    #[test] fn rejects_ram_bad_attributes_duplicate_and_bad_descriptors(){
        let s=span();let a=s.page_start;
        for kind in [1,2,3,4,5,6,7,8,9,10,12,14,15]{
            assert_eq!(s.classify(&desc(kind,a,1,8),48),Err(Error::MemoryType{page:a,kind}));
        }
        for attr in [1<<63,0x40000,0x20000,0x2000,0x1000]{
            assert_eq!(s.classify(&desc(11,a,1,attr),48),Err(Error::Protected{page:a,attributes:attr}));
        }
        let dup=[desc(11,a,1,0),desc(0,a,1,0)].concat();
        assert_eq!(s.classify(&dup,48),Err(Error::DescriptorOverlap(a)));
        for m in [desc(0,a+1,1,0),desc(11,a,0,0)]{
            assert_eq!(s.classify(&m,48),Err(Error::MapLayout));
        }
    }
    #[test] fn reads_each_page_and_classifies_pat_selectors(){
        let s=span();let a=s.page_start;
        let pat=Pat::decode(0x0007_0406_0007_0406).unwrap();
        let stats=s.inspect(Some(pat),|va|Some(Page{selector:((va-a)/PAGE) as u8,size:4096,..good(va)})).unwrap();
        assert_eq!(stats.selectors,[1,1,1,0,0,0,0,0]);
        assert_eq!(stats.pat_types, (1<<6)|(1<<4)|(1<<7));
        assert_eq!(stats.leaf4k,3);
        assert_eq!(s.inspect(None,|va|Some(good(va))).unwrap().pat_types,0);
        assert_eq!(Pat::decode(2),Err(Error::PatEntry{index:0,value:2}));
        assert_eq!(Pat::decode(0x80),Err(Error::PatEntry{index:0,value:128}));
    }
    #[test] fn rejects_missing_alias_access_and_invalid_cache_or_size(){
        let s=span();let last=s.page_end-PAGE;
        assert_eq!(s.inspect(None,|va|(va!=last).then_some(good(va))),Err(Error::Missing(last)));
        assert_eq!(s.inspect(None,|va|Some(Page{physical:if va==last{va-PAGE}else{va},..good(va)})),Err(Error::Alias{va:last,pa:last-PAGE}));
        assert_eq!(s.inspect(None,|va|Some(Page{writable:va!=last,..good(va)})),Err(Error::Access(last)));
        assert_eq!(s.inspect(None,|va|Some(Page{size:8192,..good(va)})),Err(Error::LeafSize(s.base)));
        assert_eq!(s.inspect(None,|va|Some(Page{selector:4,..good(va)})),Err(Error::CacheSelector(s.base)));
    }
}
