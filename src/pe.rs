//! Bounded inventory of the loaded AMD64 PE32+ EFI application's headers.
//! Parse virtual addresses (RVAs), not file offsets; no section body reads.
const PAGE:u32=4096;
const MAX_SECTIONS:usize=16;
const READ:u32=0x4000_0000;
const WRITE:u32=0x8000_0000;
const EXECUTE:u32=0x2000_0000;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {
    Header, Machine, Optional, Extent, SectionCount, SectionName(usize),
    SectionRange(usize), Overlap(usize), SectionFlags(usize), Entry,
    ResourceRole, Lookup(u32), MissingAccess(u32),
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Role { Header, Code, ReadOnly, Data, Gap }
impl Role {
    pub const ALL:[Self;5]=[Self::Header,Self::Code,Self::ReadOnly,Self::Data,Self::Gap];
    pub fn label(self)->&'static str {
        match self {Self::Header=>"header",Self::Code=>"rx",Self::ReadOnly=>"ro",Self::Data=>"rw",Self::Gap=>"gap"}
    }
    fn index(self)->usize { self as usize }
    fn expected(self)->Access {
        Access{read:self!=Self::Gap,write:self==Self::Data,execute:self==Self::Code,user:false}
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Section {
    name:[u8;8],
    pub rva:u32, pub virtual_bytes:u32,pub raw_bytes:u32,pub page_end:u32,
    pub flags:u32,pub role:Role,
}
impl Section {
    const EMPTY:Self=Self{name:[0;8],rva:0,virtual_bytes:0,raw_bytes:0,page_end:0,flags:0,role:Role::Gap};
    pub fn name(&self)->&str {
        let n=self.name.iter().position(|&b|b==0).unwrap_or(8);
        // Only validated printable ASCII is stored.
        core::str::from_utf8(&self.name[..n]).unwrap()
    }
}
#[derive(Clone,Copy,Debug)]
pub struct Sections {
    sections:[Section;MAX_SECTIONS],
    count:usize,
    pub image_bytes:u32,
    pub header_bytes:u32,
    pub entry_rva:u32,
}
fn u16_at(b:&[u8],i:usize)->Option<u16> {
    Some(u16::from_le_bytes(b.get(i..i.checked_add(2)?)?.try_into().ok()?))
}
fn u32_at(b:&[u8],i:usize)->Option<u32> {
    Some(u32::from_le_bytes(b.get(i..i.checked_add(4)?)?.try_into().ok()?))
}
fn round(n:u32)->Option<u32> { Some(n.checked_add(PAGE-1)?&!(PAGE-1)) }
fn table(b:&[u8])->Option<(usize,usize,usize)> {
    if b.get(..2)?!=b"MZ" {return None;}
    let pe=u32_at(b,60)? as usize;
    if pe<64 || b.get(pe..pe.checked_add(4)?)?!=b"PE\0\0" {return None;}
    let opt=pe.checked_add(24)?;
    let len=u16_at(b,pe+20)? as usize;
    Some((pe,opt,opt.checked_add(len)?))
}
impl Sections {
    pub fn parse(b:&[u8],loaded_bytes:u64)->Result<Self,Error> {
        use Error::*;
        let (pe,opt,first)=table(b).ok_or(Header)?;
        let count=u16_at(b,pe+6).ok_or(Header)? as usize;
        if count==0||count>MAX_SECTIONS{return Err(SectionCount);}
        if u16_at(b,pe+4)!=Some(0x8664)||u16_at(b,pe+22).ok_or(Header)?&2==0{return Err(Machine);}
        if first-opt<112||u16_at(b,opt)!=Some(0x20b)||u16_at(b,opt+68)!=Some(10){return Err(Optional);}
        let dirs=u32_at(b,opt+108).ok_or(Optional)? as usize;
        if dirs>(first-opt-112)/8{return Err(Optional);}
        let alignment=u32_at(b,opt+32).ok_or(Optional)?;
        let file_alignment=u32_at(b,opt+36).ok_or(Optional)?;
        if alignment!=PAGE||!(512..=PAGE).contains(&file_alignment)||!file_alignment.is_power_of_two(){return Err(Optional);}
        let image_bytes=u32_at(b,opt+56).ok_or(Extent)?;
        let header_bytes=u32_at(b,opt+60).ok_or(Extent)?;
        if u64::from(image_bytes)!=loaded_bytes||image_bytes==0||image_bytes%PAGE!=0
            ||header_bytes==0||header_bytes>PAGE||header_bytes%file_alignment!=0
            ||first.checked_add(count*40).ok_or(Header)?>header_bytes as usize
            ||header_bytes as usize>b.len()||header_bytes>image_bytes{return Err(Extent);}
        let entry_rva=u32_at(b,opt+16).ok_or(Entry)?;
        let mut result=Self{sections:[Section::EMPTY;MAX_SECTIONS],count,image_bytes,header_bytes,entry_rva};
        let mut prev_end=round(header_bytes).ok_or(Extent)?;
        for i in 0..count {
            let at=first+i*40;
            let name:[u8;8]=b.get(at..at+8).ok_or(Header)?.try_into().unwrap();
            let n=name.iter().position(|&b|b==0).unwrap_or(8);
            if n==0||!name[..n].iter().all(|c|c.is_ascii_alphanumeric()||matches!(*c,b'.'|b'_'|b'$'))
                ||name[n..].iter().any(|&b|b!=0){return Err(SectionName(i));}
            let virtual_bytes=u32_at(b,at+8).ok_or(Header)?;
            let rva=u32_at(b,at+12).ok_or(Header)?;
            let raw_bytes=u32_at(b,at+16).ok_or(Header)?;
            let flags=u32_at(b,at+36).ok_or(Header)?;
            if virtual_bytes==0||rva%PAGE!=0||raw_bytes%file_alignment!=0{return Err(SectionRange(i));}
            let page_end=rva.checked_add(round(virtual_bytes.max(raw_bytes)).ok_or(SectionRange(i))?).ok_or(SectionRange(i))?;
            if page_end>image_bytes{return Err(SectionRange(i));}
            if rva<prev_end{return Err(Overlap(i));}
            let role=match flags&(READ|WRITE|EXECUTE) {
                READ=>Role::ReadOnly,
                x if x==READ|EXECUTE=>Role::Code,
                x if x==READ|WRITE=>Role::Data,
                _=>return Err(SectionFlags(i)),
            };
            result.sections[i]=Section{name,rva,virtual_bytes,raw_bytes,page_end,flags,role};
            prev_end=page_end;
        }
        if !result.contains_role(u64::from(entry_rva),1,Role::Code){return Err(Entry);}
        Ok(result)
    }
    pub fn sections(&self)->&[Section] { &self.sections[..self.count] }
    // Runtime objects must fit in the virtual extent, not mere file padding.
    pub fn contains_role(&self,rva:u64,bytes:u64,role:Role)->bool {
        bytes!=0&&self.sections().iter().any(|s|s.role==role&&rva>=u64::from(s.rva)
            &&rva.checked_add(bytes).is_some_and(|end|end<=u64::from(s.rva)+u64::from(s.virtual_bytes)))
    }
    pub fn page_role(&self,rva:u32)->Role {
        if rva<PAGE {return Role::Header;}
        self.sections().iter().find(|s|s.rva<=rva&&rva<s.page_end).map_or(Role::Gap,|s|s.role)
    }
    pub fn audit(&self,mut lookup:impl FnMut(u32)->Option<Access>)->Result<[RoleStats;5],Error> {
        let mut stats=[RoleStats::default();5];
        for rva in (0..self.image_bytes).step_by(PAGE as usize) {
            let role=self.page_role(rva);
            let want=role.expected();
            let got=lookup(rva).ok_or(Error::Lookup(rva))?;
            if (want.read&&!got.read)||(want.write&&!got.write)||(want.execute&&!got.execute) {
                return Err(Error::MissingAccess(rva));
            }
            let s=&mut stats[role.index()];
            s.pages+=1;s.read+=got.read as u32;s.write+=got.write as u32;
            s.execute+=got.execute as u32;s.user+=got.user as u32;
            s.excess_read+=(got.read&&!want.read) as u32;
            s.excess_write+=(got.write&&!want.write) as u32;
            s.excess_execute+=(got.execute&&!want.execute) as u32;
            s.mismatch+=(got!=want) as u32;
        }
        Ok(stats)
    }
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct Access {pub read:bool,pub write:bool,pub execute:bool,pub user:bool}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct RoleStats {
    pub pages:u32,pub read:u32,pub write:u32,pub execute:u32,pub user:u32,
    pub excess_read:u32,pub excess_write:u32,pub excess_execute:u32,pub mismatch:u32,
}

// CI-only mutation of a private copy, never the loaded header or tables.
#[cfg(feature="test-section-overlap")]
pub fn inject_overlap(b:&mut [u8])->Option<()> {
    let (_,_,first)=table(b)?;
    let rva=u32_at(b,first+12)?;
    b.get_mut(first+52..first+56)?.copy_from_slice(&rva.to_le_bytes());
    Some(())
}
#[cfg(feature="test-section-resource")]
pub fn inject_readonly_data(b:&mut [u8])->Option<()> {
    let (pe,_,first)=table(b)?;
    let count=u16_at(b,pe+6)? as usize;
    for i in 0..count.min(MAX_SECTIONS) {
        let at=first+i*40+36;
        let f=u32_at(b,at)?;
        if f&(READ|WRITE|EXECUTE)==READ|WRITE {
            b.get_mut(at..at+4)?.copy_from_slice(&(f&!WRITE).to_le_bytes());
            return Some(());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put16(b:&mut[u8],i:usize,v:u16){b[i..i+2].copy_from_slice(&v.to_le_bytes());}
    fn put32(b:&mut[u8],i:usize,v:u32){b[i..i+4].copy_from_slice(&v.to_le_bytes());}
    const PE:usize=0x80;
    const OPT:usize=PE+24;
    const FIRST:usize=OPT+240;
    fn fixture()->[u8;4096] {
        let mut b=[0;4096];b[..2].copy_from_slice(b"MZ");put32(&mut b,60,PE as u32);
        b[PE..PE+4].copy_from_slice(b"PE\0\0");put16(&mut b,PE+4,0x8664);
        put16(&mut b,PE+6,3);put16(&mut b,PE+20,240);put16(&mut b,PE+22,2);
        put16(&mut b,OPT,0x20b);put16(&mut b,OPT+68,10);
        put32(&mut b,OPT+16,0x1100);put32(&mut b,OPT+32,4096);put32(&mut b,OPT+36,512);
        put32(&mut b,OPT+56,0x8000);put32(&mut b,OPT+60,512);put32(&mut b,OPT+108,16);
        for (i,(name,rva,v,raw,flags)) in [
            (b".text\0\0\0",0x1000,0x1234,0x1400,READ|EXECUTE),
            (b".rdata\0\0",0x3000,0x100,0x200,READ),
            (b".data\0\0\0",0x5000,0x2100,0x200,READ|WRITE)
        ].into_iter().enumerate(){
            let at=FIRST+i*40;b[at..at+8].copy_from_slice(name);
            put32(&mut b,at+8,v);put32(&mut b,at+12,rva);
            put32(&mut b,at+16,raw);put32(&mut b,at+36,flags);
        }
        // Three section headers extend beyond 512 bytes.
        put32(&mut b,OPT+60,1024);b
    }
    #[test] fn roles_and_zero_fill() {
        let p=Sections::parse(&fixture(),0x8000).unwrap();
        assert_eq!(p.sections()[0].name(),".text");
        assert_eq!(p.sections()[2].page_end,0x8000);
        assert!(p.contains_role(0x7000,0x100,Role::Data));
        assert!(!p.contains_role(0x7000,0x101,Role::Data));
        assert!(!p.contains_role(0x5000,u64::MAX,Role::Data));
        assert_eq!((p.page_role(0),p.page_role(0x2000),p.page_role(0x3000),p.page_role(0x4000),p.page_role(0x6000)),(Role::Header,Role::Code,Role::ReadOnly,Role::Gap,Role::Data));
    }
    #[test] fn malformed_headers_and_bounds() {
        for len in [0,63,PE+23,FIRST+119,1023] {assert!(Sections::parse(&fixture()[..len],0x8000).is_err());}
        let mut b=fixture();put32(&mut b,60,u32::MAX);assert!(Sections::parse(&b,0x8000).is_err());
        assert_eq!(Sections::parse(&fixture(),0x9000).unwrap_err(),Error::Extent);
        let mut b=fixture();put16(&mut b,PE+6,17);assert_eq!(Sections::parse(&b,0x8000).unwrap_err(),Error::SectionCount);
        let mut b=fixture();put32(&mut b,FIRST+80+8,u32::MAX);assert_eq!(Sections::parse(&b,0x8000).unwrap_err(),Error::SectionRange(2));
    }
    #[test] fn rejects_overlap_bad_roles_and_entry() {
        let mut b=fixture();put32(&mut b,FIRST+52,0x2000);assert_eq!(Sections::parse(&b,0x8000).unwrap_err(),Error::Overlap(1));
        let mut b=fixture();put32(&mut b,FIRST+36,READ|WRITE|EXECUTE);assert_eq!(Sections::parse(&b,0x8000).unwrap_err(),Error::SectionFlags(0));
        let mut b=fixture();put32(&mut b,OPT+16,0x5000);assert_eq!(Sections::parse(&b,0x8000).unwrap_err(),Error::Entry);
    }
    #[test] fn audit_reports_excess_and_rejects_missing() {
        let p=Sections::parse(&fixture(),0x8000).unwrap();
        let stats=p.audit(|_|Some(Access{read:true,write:true,execute:true,user:false})).unwrap();
        assert_eq!(stats.map(|s|s.pages),[1,2,1,3,1]);
        assert_eq!(stats.map(|s|s.excess_write),[1,2,1,0,1]);
        assert_eq!(stats.map(|s|s.excess_execute),[1,0,1,3,1]);
        assert_eq!(stats.map(|s|s.mismatch),[1,2,1,3,1]);
        assert_eq!(p.audit(|rva|Some(p.page_role(rva).expected())).unwrap().map(|s|s.mismatch),[0;5]);
        assert_eq!(p.audit(|rva|Some(Access{execute:rva!=0x2000,..p.page_role(rva).expected()})),Err(Error::MissingAccess(0x2000)));
        assert_eq!(p.audit(|rva|(rva!=0x7000).then(||p.page_role(rva).expected())),Err(Error::Lookup(0x7000)));
    }
}
