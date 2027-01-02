//! Pointer-free, bounded MP Services snapshot (AMD64 PI protocol).
pub const LIMIT:usize=256;
pub const BYTES:usize=3112;
const RECORD_OFFSET:usize=32;
pub const CHECKSUM:usize=RECORD_OFFSET+LIMIT*12;
pub const NOT_FOUND:u64=0x800000000000000e;
pub const ABSENT:u32=0;
pub const VALID:u32=1;
pub const CALL_ERROR:u32=2;
pub const MALFORMED:u32=3;
pub const CHANGED:u32=4;
pub const UNAVAILABLE:u32=1;
pub const MADT:u32=2;
pub const ID:u32=4;
pub const BSP:u32=8;
pub const HEALTH:u32=16;
pub const MULTIPLE:u32=32;
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct Processor{pub id:u64,pub flags:u32}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct Snapshot{
    pub state:u32,pub status:u64,pub total:u16,pub enabled:u16,pub who:u16,
    entries:[Processor;LIMIT],
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error{Layout,Checksum,Fields}
pub fn checksum(bytes:&[u8])->u32{
    bytes.iter().fold(0x811c9dc5u32,|h,&v|(h^u32::from(v)).wrapping_mul(0x01000193))
}
impl Snapshot{
    pub fn unavailable(state:u32,status:u64)->Self{
        Self{state,status,total:0,enabled:0,who:u16::MAX,entries:[Processor::default();LIMIT]}
    }
    pub fn records(&self)->&[Processor]{&self.entries[..usize::from(self.total).min(LIMIT)]}
    fn check(&self)->Result<(),Error>{
        if self.state!=VALID{
            if !matches!(self.state,ABSENT|CALL_ERROR|MALFORMED|CHANGED)||
                (matches!(self.state,ABSENT|CALL_ERROR)!=(self.status!=0))||
                self.total!=0||self.enabled!=0||self.who!=u16::MAX||
                self.entries.iter().any(|e|*e!=Processor::default()){return Err(Error::Fields);}
            return Ok(());
        }
        let n=usize::from(self.total);
        if self.status!=0||n==0||n>LIMIT||self.enabled==0||self.enabled>self.total||self.who>=self.total{return Err(Error::Fields);}
        let mut en=0;let mut bsp=0;
        for (i,p) in self.records().iter().enumerate(){
            if p.id>=u64::from(u32::MAX)||p.flags&!7!=0||
                self.records()[..i].iter().any(|x|x.id==p.id){return Err(Error::Fields);}
            if p.flags&2!=0{en+=1;}
            if p.flags&1!=0{
                bsp+=1;
                if p.flags&2==0||i!=usize::from(self.who){return Err(Error::Fields);}
            }
        }
        if en!=self.enabled||bsp!=1||self.entries[n..].iter().any(|e|*e!=Processor::default()){return Err(Error::Fields);}
        Ok(())
    }
    // Query only read-only functions before the final memory-map request.
    // Read every record twice and repeat counts/WhoAmI, detecting changes
    // observed during collection; this is not an atomic firmware snapshot.
    pub fn collect(
        mut counts:impl FnMut()->Result<(usize,usize),u64>,
        mut who:impl FnMut()->Result<usize,u64>,
        mut record:impl FnMut(usize)->Result<Processor,u64>,
    )->Self{
        let error=|s|Self::unavailable(CALL_ERROR,s);
        let invalid=||Self::unavailable(MALFORMED,0);
        let changed=||Self::unavailable(CHANGED,0);
        let (n,en)=match counts(){Ok(v)=>v,Err(s)=>return error(s)};
        if n==0||n>LIMIT||en==0||en>n{return invalid();}
        let index=match who(){Ok(v)=>v,Err(s)=>return error(s)};
        if index>=n{return invalid();}
        let mut out=Self{state:VALID,status:0,total:n as u16,enabled:en as u16,who:index as u16,
            entries:[Processor::default();LIMIT]};
        for i in 0..n{out.entries[i]=match record(i){Ok(v)=>v,Err(s)=>return error(s)};}
        if out.check().is_err(){return invalid();}
        for i in 0..n{
            match record(i){Ok(v) if v==out.entries[i]=>{},Ok(_)=>return changed(),Err(s)=>return error(s)}
        }
        match counts(){Ok(v) if v==(n,en)=>{},Ok(_)=>return changed(),Err(s)=>return error(s)}
        match who(){Ok(v) if v==index=>{},Ok(_)=>return changed(),Err(s)=>return error(s)}
        out
    }
    pub fn encode(&self)->Result<[u8;BYTES],Error>{
        self.check()?;
        let mut w=[0;BYTES];
        w[..8].copy_from_slice(b"VELIXMP1");
        w[8..10].copy_from_slice(&1u16.to_le_bytes());
        w[10..12].copy_from_slice(&(BYTES as u16).to_le_bytes());
        w[12..16].copy_from_slice(&self.state.to_le_bytes());
        w[16..18].copy_from_slice(&self.total.to_le_bytes());
        w[18..20].copy_from_slice(&self.enabled.to_le_bytes());
        w[20..22].copy_from_slice(&self.who.to_le_bytes());
        w[24..32].copy_from_slice(&self.status.to_le_bytes());
        for (i,p) in self.records().iter().enumerate(){
            let at=RECORD_OFFSET+12*i;
            w[at..at+8].copy_from_slice(&p.id.to_le_bytes());
            w[at+8..at+12].copy_from_slice(&p.flags.to_le_bytes());
        }
        let sum=checksum(&w[..CHECKSUM]);w[CHECKSUM..CHECKSUM+4].copy_from_slice(&sum.to_le_bytes());Ok(w)
    }
    pub fn decode(w:&[u8])->Result<Self,Error>{
        if w.len()!=BYTES{return Err(Error::Layout);}
        let u16at=|p|u16::from_le_bytes(w[p..p+2].try_into().unwrap());
        let u32at=|p|u32::from_le_bytes(w[p..p+4].try_into().unwrap());
        let u64at=|p|u64::from_le_bytes(w[p..p+8].try_into().unwrap());
        if u32at(CHECKSUM)!=checksum(&w[..CHECKSUM]){return Err(Error::Checksum);}
        if &w[..8]!=b"VELIXMP1"||u16at(8)!=1||usize::from(u16at(10))!=BYTES||
            u16at(22)!=0||u32at(CHECKSUM+4)!=0{return Err(Error::Fields);}
        let mut out=Self{state:u32at(12),status:u64at(24),total:u16at(16),enabled:u16at(18),who:u16at(20),
            entries:[Processor::default();LIMIT]};
        for (i,p) in out.entries.iter_mut().enumerate(){let at=RECORD_OFFSET+12*i;*p=Processor{id:u64at(at),flags:u32at(at+8)};}
        out.check()?;Ok(out)
    }
    // Test build only: change a copied BSP identity while keeping a valid
    // snapshot format and checksum. No firmware or hardware state changes.
    #[cfg(feature="test-mp-id")]
    pub fn test_bsp_id(&mut self)->Option<(u64,u64)>{
        if self.state!=VALID||self.total!=1{return None;}
        let p=&mut self.entries[usize::from(self.who)];
        let old=p.id;p.id^=1;Some((old,p.id))
    }
    pub fn compare(&self,madt_ok:bool,madt:impl IntoIterator<Item=(u32,bool)>,bsp_id:u32)->Comparison{
        if self.state!=VALID||self.check().is_err(){return Comparison{blockers:UNAVAILABLE,matched:0,madt_count:0};}
        let mut blockers=0;let mut matched=0;let mut madt_count=0;let mut madt_enabled=0;
        if !madt_ok{blockers|=MADT;}
        for (id,on) in madt{
            madt_count+=1;madt_enabled+=usize::from(on);
            if self.records().iter().any(|p|p.id==u64::from(id)&&(p.flags&2!=0)==on){matched+=1;}
            else{blockers|=ID;}
        }
        if madt_count!=usize::from(self.total)||madt_enabled!=usize::from(self.enabled){blockers|=MADT;}
        if matched!=usize::from(self.total){blockers|=ID;}
        if self.entries[usize::from(self.who)].id!=u64::from(bsp_id){blockers|=BSP;}
        if self.records().iter().any(|p|p.flags&2!=0&&p.flags&4==0){blockers|=HEALTH;}
        if self.total!=1||self.enabled!=1{blockers|=MULTIPLE;}
        Comparison{blockers,matched,madt_count}
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Comparison{pub blockers:u32,pub matched:usize,pub madt_count:usize}

#[cfg(test)]
mod tests{
    use super::*;
    fn one()->Snapshot{Snapshot::collect(||Ok((1,1)),||Ok(0),|_|Ok(Processor{id:0,flags:7}))}
    #[test]fn complete_wire_and_compare(){let s=one();let w=s.encode().unwrap();assert_eq!(w.len(),BYTES);assert_eq!(Snapshot::decode(&w),Ok(s.clone()));assert_eq!(s.compare(true,[(0,true)],0),Comparison{blockers:0,matched:1,madt_count:1});}
    #[test]fn unavailable_empty(){for (state,status) in [(ABSENT,NOT_FOUND),(CALL_ERROR,5),(MALFORMED,0),(CHANGED,0)]{
        let s=Snapshot::unavailable(state,status);assert_eq!(Snapshot::decode(&s.encode().unwrap()),Ok(s.clone()));assert_eq!(s.compare(true,[(0,true)],0).blockers,UNAVAILABLE);}}
    #[test]fn corruption_and_padding(){let w=one().encode().unwrap();for i in [0,12,16,24,32,40,3060,CHECKSUM]{let mut b=w;b[i]^=1;assert_eq!(Snapshot::decode(&b),Err(Error::Checksum));}
        let mut b=w;b[CHECKSUM+4]=1;assert_eq!(Snapshot::decode(&b),Err(Error::Fields));
        let mut b=w;b[44]=1;let sum=checksum(&b[..CHECKSUM]);b[CHECKSUM..CHECKSUM+4].copy_from_slice(&sum.to_le_bytes());assert_eq!(Snapshot::decode(&b),Err(Error::Fields));
        assert_eq!(Snapshot::decode(&w[..BYTES-1]),Err(Error::Layout));}
    #[test]fn bad_counts_and_who(){for (n,en) in [(0,0),(257,1),(2,0),(1,2)]{assert_eq!(Snapshot::collect(||Ok((n,en)),||panic!(),|_|panic!()).state,MALFORMED);}
        assert_eq!(Snapshot::collect(||Ok((1,1)),||Ok(1),|_|panic!()).state,MALFORMED);}
    #[test]fn flags_and_duplicate_id(){for p in [Processor{id:0,flags:1},Processor{id:0,flags:6},Processor{id:0,flags:15},Processor{id:u64::MAX,flags:7}]{assert_eq!(Snapshot::collect(||Ok((1,1)),||Ok(0),|_|Ok(p)).state,MALFORMED);}
        assert_eq!(Snapshot::collect(||Ok((2,2)),||Ok(0),|i|Ok(Processor{id:0,flags:if i==0{7}else{6}})).state,MALFORMED);}
    #[test]fn failed_and_changed_reads(){assert_eq!(Snapshot::collect(||Err(4),||panic!(),|_|panic!()).status,4);
        let mut i=0;assert_eq!(Snapshot::collect(||Ok((1,1)),||Ok(0),|_|{i+=1;Ok(Processor{id:i,flags:7})}).state,CHANGED);
        let mut i=0;assert_eq!(Snapshot::collect(||{i+=1;Ok((i,1))},||Ok(0),|_|Ok(Processor{id:0,flags:7})).state,CHANGED);}
    #[test]fn compare_disagreements(){let s=one();assert_eq!(s.compare(false,[(0,true)],0).blockers,MADT);assert_eq!(s.compare(true,[(1,true)],1).blockers,ID|BSP);
        assert_eq!(s.compare(true,[(0,false)],0).blockers,MADT|ID);assert_eq!(s.compare(true,[(0,true),(1,false)],0).blockers,MADT|ID);}
    #[test]fn multi_and_unhealthy(){let s=Snapshot::collect(||Ok((2,2)),||Ok(0),|i|Ok(Processor{id:i as u64,flags:if i==0{3}else{6}}));assert_eq!(s.state,VALID);assert_eq!(s.compare(true,[(0,true),(1,true)],0).blockers,MULTIPLE|HEALTH);}
    #[test]fn full_capacity(){let s=Snapshot::collect(||Ok((LIMIT,LIMIT)),||Ok(0),|i|Ok(Processor{id:i as u64,flags:if i==0{7}else{6}}));assert_eq!(s.state,VALID);assert_eq!(Snapshot::decode(&s.encode().unwrap()),Ok(s));}
}
