//! Conservative topology gate, not evidence that firmware APs are stopped.
pub const ROOTS:u32=1;
pub const RECORDS:u32=2;
pub const APIC:u32=4;
pub const ID:u32=8;
pub const MULTIPLE:u32=16;
pub const CPUID:u32=32;
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct Entry{pub kind:u8,pub uid:u32,pub id:u32,pub flags:u32}
pub struct Inventory{entries:[Entry;256],used:usize,pub complete:bool,pub invalid:bool}
impl Inventory{
    pub fn new()->Self{Self{entries:[Entry::default();256],used:0,complete:false,invalid:false}}
    pub fn entries(&self)->&[Entry]{&self.entries[..self.used]}
    pub fn add(&mut self,e:Entry){
        if self.used==self.entries.len(){self.invalid=true;return;}
        if !matches!(e.kind,0|9)||e.kind==0&&(e.uid>255||e.id>=255)||e.kind==9&&e.id==u32::MAX||
            e.flags&!3!=0||self.entries().iter().any(|old|old.id==e.id||old.uid==e.uid){self.invalid=true;}
        self.entries[self.used]=e;self.used+=1;
    }
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct Level{pub eax:u32,pub ebx:u32,pub ecx:u32,pub edx:u32}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Cpu{
    pub max:u32,pub ebx:u32,pub ecx:u32,pub edx:u32,
    pub apic_base:Option<u64>,pub x2id:Option<u32>,
    // 0 means no structured topology leaf; otherwise 0xb or 0x1f.
    pub leaf:u32,pub levels:[Level;8],pub n:usize,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct ResultView{pub blockers:u32,pub enabled:usize,pub online:usize,pub disabled:usize,
    pub bsp_matches:usize,pub id:u32,pub logical_max:u32,pub level_max:u32}
pub fn evaluate(roots:bool,inventory:&Inventory,c:Cpu)->ResultView{
    let mut b=0;
    if !roots{b|=ROOTS;}
    if !inventory.complete||inventory.invalid||inventory.used==0{b|=RECORDS;}
    let logical_max=(c.ebx>>16)&255;
    let leaf1_id=c.ebx>>24;
    let mut id=leaf1_id;
    let mut level_max=0;
    let mut level_bad=false;
    let mut full_id=None;
    if c.leaf!=0{
        if !matches!(c.leaf,0xb|0x1f)||c.max<c.leaf||c.n<2||c.n>c.levels.len(){level_bad=true;}
        else{
            let mut last_shift=0;let mut last_count=0;let mut types=0u32;
            for (i,l) in c.levels[..c.n].iter().enumerate(){
                let count=l.ebx&65535;let kind=(l.ecx>>8)&255;let shift=l.eax&31;
                if l.ecx&255!=i as u32{level_bad=true;}
                if i==c.n-1{
                    if kind!=0||count!=0{level_bad=true;}
                    continue;
                }
                if count==0||kind==0||kind>=32||count>1u32<<shift||
                    shift<last_shift||count<last_count{level_bad=true;}
                if kind<32{let bit=1<<kind;if types&bit!=0{level_bad=true;}types|=bit;}
                if let Some(old)=full_id{if old!=l.edx{level_bad=true;}}else{full_id=Some(l.edx);}
                last_shift=shift;last_count=count;level_max=level_max.max(count);
            }
            if level_max==0{level_bad=true;}
        }
    }else if c.n!=0{level_bad=true;}
    if let Some(full)=full_id{if full&255!=leaf1_id{b|=ID;}id=full;}
    if logical_max>1||level_max>1||c.edx&(1<<28)!=0&&logical_max!=1||level_bad||c.max<1{b|=CPUID;}
    let capable=c.edx&(1<<9)!=0&&c.edx&(1<<5)!=0;
    let base=c.apic_base.unwrap_or(0);
    if !capable||c.apic_base.is_none()||base&(1<<8)==0||base&(1<<11)==0{b|=APIC;}
    let x2=base&(1<<10)!=0;
    if x2{
        if c.ecx&(1<<21)==0||c.x2id.is_none(){b|=APIC;}
        if let Some(x)=c.x2id{if x&255!=leaf1_id||full_id.is_some_and(|f|f!=x){b|=ID;}id=x;}
    }else if c.x2id.is_some()||id>255{b|=ID;}
    let mut enabled=0;let mut online=0;let mut disabled=0;let mut bsp_matches=0;
    for e in inventory.entries(){
        if e.flags&1!=0{enabled+=1;if e.id==id{bsp_matches+=1;}}
        else if e.flags&2!=0{online+=1;}
        else{disabled+=1;}
    }
    if bsp_matches!=1{b|=ID;}
    if inventory.used!=1||enabled!=1||online!=0||disabled!=0{b|=MULTIPLE;}
    ResultView{blockers:b,enabled,online,disabled,bsp_matches,id,logical_max,level_max}
}
#[cfg(test)]
mod tests{
    use super::*;
    fn cpu()->Cpu{Cpu{max:0xd,ebx:1<<16,ecx:0,edx:(1<<9)|(1<<5),apic_base:Some(0xfee00900),x2id:None,leaf:0,levels:[Level::default();8],n:0}}
    fn inv()->Inventory{let mut i=Inventory::new();i.add(Entry{kind:0,uid:0,id:0,flags:1});i.complete=true;i}
    #[test]fn one_cpu(){let v=evaluate(true,&inv(),cpu());assert_eq!(v.blockers,0);assert_eq!(v.bsp_matches,1);}
    #[test]fn missing_roots_and_records(){let mut i=inv();i.complete=false;assert_eq!(evaluate(false,&i,cpu()).blockers,ROOTS|RECORDS);}
    #[test]fn all_other_records_block(){for flags in [0,1,2]{let mut i=inv();i.add(Entry{kind:0,uid:1,id:1,flags});assert_eq!(evaluate(true,&i,cpu()).blockers,MULTIPLE);}}
    #[test]fn duplicate_ids_or_uids(){for (uid,id) in [(0,1),(1,0)]{let mut i=inv();i.add(Entry{kind:9,uid,id,flags:0});assert!(i.invalid);assert!(evaluate(true,&i,cpu()).blockers&RECORDS!=0);}}
    #[test]fn reserved_records_and_capacity(){for e in [Entry{kind:0,uid:1,id:255,flags:1},Entry{kind:9,uid:1,id:u32::MAX,flags:1},Entry{kind:9,uid:1,id:1,flags:4}]{let mut i=inv();i.add(e);assert!(i.invalid);}
        let mut i=Inventory::new();for j in 0..257{i.add(Entry{kind:9,uid:j,id:j,flags:1});}assert_eq!(i.entries().len(),256);assert!(i.invalid);}
    #[test]fn require_bsp_and_identity(){let mut c=cpu();c.apic_base=Some(0xfee00800);assert_eq!(evaluate(true,&inv(),c).blockers,APIC);c=cpu();c.ebx|=1<<24;assert_eq!(evaluate(true,&inv(),c).blockers,ID);}
    #[test]fn package_limit_is_not_active_count(){let mut c=cpu();c.ebx=4<<16;assert_eq!(evaluate(true,&inv(),c).blockers,CPUID);c.ebx=0;c.edx|=1<<28;assert_eq!(evaluate(true,&inv(),c).blockers,CPUID);}
    #[test]fn extended_topology(){let mut c=cpu();c.max=0x1f;c.leaf=0x1f;c.n=3;c.levels[0]=Level{eax:0,ebx:1,ecx:0x100,edx:0};c.levels[1]=Level{eax:0,ebx:1,ecx:0x201,edx:0};c.levels[2]=Level{ecx:2,..Level::default()};assert_eq!(evaluate(true,&inv(),c).blockers,0);c.levels[1].ebx=2;assert_eq!(evaluate(true,&inv(),c).blockers,CPUID);}
    #[test]fn x2_full_id(){let mut i=Inventory::new();i.add(Entry{kind:9,uid:10,id:257,flags:1});i.complete=true;let mut c=cpu();c.apic_base=Some(0xfee00d00);c.ecx=1<<21;c.ebx|=1<<24;c.x2id=Some(257);assert_eq!(evaluate(true,&i,c).blockers,0);c.x2id=Some(1);assert_eq!(evaluate(true,&i,c).blockers,ID);}
    #[test]fn missing_terminator(){let mut c=cpu();c.leaf=0xb;c.n=1;c.levels[0]=Level{eax:0,ebx:1,ecx:0x100,edx:0};assert_eq!(evaluate(true,&inv(),c).blockers,CPUID);}
}
