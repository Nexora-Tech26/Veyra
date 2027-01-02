from pathlib import Path
from PIL import Image
import re
log = Path("out/serial.log").read_text()
for message in ["[TRACE] [uefi] Entered EFI stub", "[DEBUG] [boot] BootInfo v2", "[INFO] [display] Framebuffer ready", "[INFO] [kernel] Boot test complete"]:
    assert message in log, message
assert re.search(r"\[INFO\] \[memory\] entries=\d+ free_pages=\d+", log)
assert "[ERROR]" not in log

assert "VEYRA_BOOTINFO_V2_OK" in Path("out/serial.log").read_text().splitlines()
assert "VEYRA_FRAMEBUFFER_OK" in Path("out/serial.log").read_text().splitlines()
im = Image.open("out/screen.ppm").convert("RGB")
im.save("out/screen.png")
s = min(im.width//320, im.height//200, 4)
x, y = (im.width-288*s)//2, (im.height-184*s)//2
assert s and im.getpixel((x,y)) == (23,38,59)
for offset in [53,78,103,128]:
    assert im.getpixel((x,y+offset*s)) == (87,230,191)
for top in [65,90,115,140]:
    line = im.crop((x,y+top*s,x+288*s,y+(top+7)*s))
    assert {rgb:n for n,rgb in line.getcolors()}.get((240,246,255),0) > 20*s*s
# These bounds apply to the QEMU smoke-test machine.
import os
free = int(re.search(r"free_pages=(\d+)", log)[1])
runs, largest, start = re.search(r"runs=(\d+) largest_pages=(\d+) start=(0x[0-9a-f]+)", log).groups()
assert int(runs)>0 and 0<int(largest)<=free<int(os.getenv("RAM_MIB","256"))*256
assert int(start,16)%4096 == 0
assert re.search(r"pages: reserved=\d+ loader=\d+ boot_services=\d+ runtime=\d+ acpi=\d+ mmio=\d+ unusable=\d+", log)
layout = re.search(r"format=(RGBX|BGRX|MASK32|MASK16) pitch_pixels=(\d+)", log)
assert layout and int(layout[2]) >= im.width

assert re.search(r'\[INFO\] \[cpu\] SSE=(true|false).*AVX2_ACTIVE=(true|false)', log)

assert re.search(r'\[INFO\] \[cpu\] CR0=0x[0-9a-f]+ CR3=0x[0-9a-f]+ CR4=0x[0-9a-f]+ EFER=0x[0-9a-f]+', log)
assert 'PE=true PG=true PAE=true LMA=true' in log

assert re.search(r'\[INFO\] \[descriptor\] GDT base=0x[0-9a-f]+ limit=\d+ IDT base=0x[0-9a-f]+ limit=\d+ entries=256', log)
assert re.search(r'\[INFO\] \[descriptor\] CS=.* CPL=0', log)

assert "Installed 256 fatal vector handlers" in log

assert "bytes=16384 TSS size=104 active=true" in log

assert "PIC masks master=0xff slave=0xff" in log

assert "RTC valid" in log
assert "TSC=" in log

assert "source=CPUID15" in log or "source=raw-tsc frequency unavailable" in log

plan = re.search(r"\[pmm\] regions=(\d+) pages=(\d+) first=(0x[0-9a-f]+)", log)
assert plan, "missing physical memory plan"
count, pages, first = (int(value, 0) for value in plan.groups())
free = int(re.search(r"free_pages=(\d+)", log)[1])
assert 0 < count <= 256 and 0 < pages <= free and free - pages <= 256
assert first >= 2**20 and first % 4096 == 0

allocation = re.search(r"allocated=2 a=(0x[0-9a-f]+) b=(0x[0-9a-f]+) remaining=(\d+)", log)
assert allocation
a, b, remaining = (int(value, 0) for value in allocation.groups())
assert a == first < b and b % 4096 == 0 and remaining == pages - 2

assert f"reused={a:#x} double_free=rejected remaining={remaining}" in log

assert f"used=2 free={pages-2} alloc=259 release=257" in log

for area in ("code", "stack"):
    mapping = re.search(rf"\[paging\] {area} va=(0x[0-9a-f]+) pa=(0x[0-9a-f]+) size=(\d+) levels=([45])", log)
    assert mapping, area
    assert mapping[1] == mapping[2] and int(mapping[3]) in (4096, 2**21, 2**30)

assert "[heap] capacity=65536 payload=4101 remaining=57344 aligned=4096 rw=ok oom=rejected" in log

assert "[stress] blocks=64 cycles=256 integrity=ok remaining=45056" in log

assert "VEYRA_BOOT_ERROR" not in log
assert log.index("[stress] blocks=") < log.index("Memory checks passed: map frames heap") < log.index("[kernel] Boot test complete")

summary = re.findall(r"\[init\] stages=7/7 memory=ok mappings=2/2 display=ready clock=(ns|ticks) pic_masked=true", log)
assert len(summary) == 1, "missing or duplicate subsystem report"
assert log.index("Framebuffer ready") < log.index("[init] stages=") < log.index("[kernel] Boot test complete")
assert log.index("PIC masks master=") < log.index("RTC valid")

assert log.splitlines().count("VEYRA_PART00087_READY") == 1
assert log.index("[init] stages=") < log.index("VEYRA_PART00087_READY") < log.index("[kernel] Boot test complete")
assert im.getpixel((x+180*s,y+5*s)) == (32,63,57)
for top in (53,78,103,128):
    assert im.getpixel((x+146*s,y+top*s)) == (148,187,255)
    for dx in (0,146):
        panel = im.crop((x+dx*s,y+(top+12)*s,x+(dx+142)*s,y+(top+19)*s))
        assert list(panel.getdata()).count((240,246,255)) > 20*s*s

handoff = re.search(r"UEFI revision=(0x[0-9a-f]+) exit_attempt=([123]) map_checksum=0x[0-9a-f]{8} verified", log)
assert handoff and int(handoff[1], 16) >= 0x20000
assert log.index("BootInfo v2") < handoff.start() < log.index("VEYRA_BOOTINFO_V2_OK")

firmware = re.search(r"\[firmware\] vendor=\[(.+?)\] revision=0x[0-9a-f]{8} tables=(\d+) truncated=false", log)
assert firmware and firmware[1] != "UNKNOWN" and int(firmware[2]) > 0
assert handoff.start() < firmware.start() < log.index("VEYRA_BOOTINFO_V2_OK")

directory = re.search(r"\[tables\] scanned=(\d+) acpi_guid=2 rsdp=(0x[0-9a-f]+) smbios_guid=[23] entry=(0x[0-9a-f]+)", log)
assert directory and directory[1] == firmware[2], "expected ACPI and SMBIOS in QEMU"
assert int(directory[2], 16) and int(directory[3], 16)
assert directory[2] != directory[3]

roots = re.search(r"RSDP revision=2 checksums=ok rsdt=(0x[0-9a-f]+) xsdt=(0x[0-9a-f]+)", log)
assert roots and int(roots[2], 16) != 0, "missing verified extended RSDP"

for root_name in ("XSDT", "RSDT"):
    report = re.search(root_name + r" entries=(\d+) rejected=0 MADT=(0x[0-9a-f]+) FADT=(0x[0-9a-f]+) HPET=(0x[0-9a-f]+)", log)
    assert report and int(report[1]) >= 3, root_name
    assert all(int(address, 16) for address in report.groups()[1:]), root_name

expected = int(os.getenv("VCPUS", "1"))
ids = re.findall(r"\[madt\] cpu apic_id=(\d+)", log)
assert len(ids) == len(set(ids)) == expected, ids
ios = re.findall(r"\[madt\] ioapic id=(\d+) address=(0x[0-9a-f]+) gsi=(\d+)", log)
assert ios and all(int(io[1],16) for io in ios)
assert log.count(f"[madt] enabled={expected} ioapics={len(ios)}") == 1

power = re.findall(r"\[fadt\] flags=0x[0-9a-f]+ sci=(\d+) reduced=false reset=(true|false)", log)
assert len(power) == 1 and int(power[0][0]) > 0
pm = re.search(r"\[fadt\] pm1a space=1 address=(0x[0-9a-f]+) bits=16", log)
assert pm and int(pm[1],16) != 0
if power[0][1] == "true":
    assert re.search(r"\[fadt\] reset space=1 address=0x[0-9a-f]+ value=0x[0-9a-f]+", log)

hpet = re.findall(r"\[hpet\] base=(0x[0-9a-f]+) timers=(\d+) bits=(32|64) number=\d+ vendor=0x[0-9a-f]+ legacy=(?:true|false) min_tick=\d+", log)
assert len(hpet) == 1, hpet
assert int(hpet[0][0], 16) == 0xfed00000 and 3 <= int(hpet[0][1]) <= 32

assert re.search(r"\[smbios\] version=[23]\.\d+ manufacturer=\[QEMU\]", log), log[-3500:]

for key, expected_value in [("manufacturer","VelixLab"), ("model","TestBoard"), ("version","RevB")]:
    lines = [line for line in log.splitlines() if f"[board] {key}" in line]
    assert len(lines) == 1, lines
    if os.getenv("RAM_MIB") == "384":
        assert lines[0].endswith(f"{key}=[{expected_value}]"), lines

modules = re.findall(r"\[ram\] slot=(\d+) KiB=Some\((\d+)\) type=(\w+) MTs=(\S+)",log)
assert modules and sum(int(m[1]) for m in modules) == int(os.getenv("RAM_MIB","256"))*1024
if os.getenv("RAM_MIB") == "384":
    assert modules[0][3] == "Some(3200)", modules

arrays = re.findall(r"\[array\] index=\d+ handle=0x[0-9a-f]+ usage=3 max_bytes=(\d+) slots=(\d+) correction=([\w-]+)", log)
assert arrays and sum(int(a[0]) for a in arrays) >= int(os.getenv("RAM_MIB","256"))*1024**2
assert sum(int(a[1]) for a in arrays) >= len(modules)
assert all(a[2] != "reserved" for a in arrays)

groups = re.findall(r"\[topology\] array=(0x[0-9a-f]+) slots=(\d+) occupied=(\d+) empty=(\d+) unknown_sizes=0 known_KiB=(\d+) status=ok",log)
assert groups and all(int(s)==int(u)+int(e) for _,s,u,e,_ in groups)
assert sum(int(g[4]) for g in groups)==int(os.getenv("RAM_MIB","256"))*1024
assert f"[topology] system_KiB={sum(int(m[1]) for m in modules)}" in log

cpus = re.findall(r"\[processor\] index=\d+ maker=\[(.*?)\] model=\[(.*?)\] cores=Some\((\d+)\) threads=Some\((\d+)\)",log)
assert cpus and sum(int(c[3]) for c in cpus)==int(os.getenv("VCPUS","1")), cpus
assert all(0<int(c[2])<=int(c[3]) for c in cpus)
if os.getenv("RAM_MIB")=="384":
    assert cpus[0][:2]==("VelixLab","TestCPU")

bios = re.findall(r"\[bios\] vendor=\[(.*?)\] version=\[(.*?)\] date=\[(.*?)\]",log)
assert len(bios)==1 and all(bios[0]), bios
cap = r"(?:None|Some\((?:true|false)\))"
assert re.search(rf"\[bios\] pci={cap} acpi={cap} uefi={cap}",log)

report = re.search(r"hardware cpu=\[(.*?)\] board=\[(.*?)\] ram_KiB=Some\((\d+)\)",log)
assert report and int(report[3]) == int(os.getenv("RAM_MIB","256"))*1024
if os.getenv("RAM_MIB") == "384":
    assert report.groups()[:2] == ("TestCPU", "TestBoard")
else:
    assert report[2] == "Not reported"

# All seven durations are intervals, not cumulative values.
stages = re.findall(r"\[boot-time\] stage=(\w+) ticks=(\d+) ns=(None|Some\(\d+\))",log)
assert [r[0] for r in stages] == ["Faults","Platform","Map","Frames","Heap","Verified","Display"], stages
total = re.findall(r"\[boot-time\] total_ticks=(\d+) hz=(\d+) total_ns=(None|Some\(\d+\))",log)
assert len(total)==1
ticks, hz = map(int,total[0][:2])
assert ticks > 0 and ticks == sum(int(r[1]) for r in stages)
def expected_ns(t):
    return f"Some({int(t)*1000000000//hz})" if hz else "None"
assert total[0][2] == expected_ns(ticks)
assert all(r[2]==expected_ns(r[1]) for r in stages)
assert log.index("Framebuffer ready") < log.index("[boot-time] stage=") < log.index("[boot-time] total_ticks=") < log.index("[init] stages=")
footer = im.crop((x+154*s,y+176*s,x+288*s,y+183*s))
assert list(footer.getdata()).count((167,186,212)) > 20*s*s

# Progress is driven by the same state machine as timing; no skipped stages.
progress = re.findall(r"\[progress\] completed=(\d+)/7 stage=(\w+)", log)
assert progress == list(zip(map(str,range(8)),["Start","Faults","Platform","Map","Frames","Heap","Verified","Display"])), progress
assert log.index("[progress] completed=6/7") < log.index("Framebuffer ready") < log.index("[progress] completed=7/7") < log.index("VEYRA_PART00087_READY")
assert im.getpixel((x,y+172*s)) == (87,230,191)
assert im.getpixel((x+288*s-1,y+174*s-1)) == (87,230,191)

# Receipt is captured before ExitBootServices and matches kernel validation.
receipt = re.findall(r"\[handoff\] map_preflight=ok entries=(\d+) attempt=([123]) checksum=(0x[0-9a-f]{8})",log)
assert len(receipt)==1,receipt
entries,attempt,checksum=receipt[0]
assert int(entries)>0
assert re.search(rf"exit_attempt={attempt} map_checksum={checksum} verified",log)
assert re.search(rf"\[memory\] entries={entries} free_pages=",log)
assert log.index("[handoff] map_preflight=ok") < log.index("BootInfo v2") < log.index("map_checksum="+checksum+" verified")

# Final milestone report must match the verified kernel facts, including
# the actual UEFI attempt and remaining physical frame count.
startup = re.findall(r"\[startup\] milestone=2 status=ready stages=7/7 memory=true mappings=2/2 pic_masked=true display=true exit_attempt=([123]) free_pages=(\d+)",log)
assert startup == [(attempt,str(remaining))],startup
assert log.index("[init] stages=") < log.index("[startup] milestone=2") < log.index("VEYRA_PART00087_READY")
for i in range(7):
    px=x+(5+40*i)*s
    assert im.getpixel((px,y+46*s)) == (87,230,191),i
    assert im.getpixel((px+38*s-1,y+48*s-1)) == (87,230,191),i
checks = im.crop((x,y+153*s,x+288*s,y+170*s))
assert list(checks.getdata()).count((87,230,191)) > 20*s*s
assert list(checks.getdata()).count((167,186,212)) > 20*s*s

# Wire ABI v6 reconstructs BootInfo and firmware snapshot.
abi = re.findall(r"\[handoff\] abi=6 header_bytes=3384 map_bytes=(\d+) stride=(\d+) descriptor_version=1 checksum=(0x[0-9a-f]{8}) exit_attempt=([123]) map_addr=(0x[0-9a-f]+) capacity=(\d+) owner=image-static verified",log)
assert len(abi)==1,abi
size,stride,wire_checksum,wire_attempt,map_addr,capacity=abi[0]
assert int(map_addr,16)>0 and int(map_addr,16)%8==0
assert int(capacity)==128*1024 and int(size)<=int(capacity)
assert int(size)==int(entries)*int(stride) and wire_checksum==checksum and wire_attempt==attempt
assert f"BootInfo v2 map_bytes={size} stride={stride}" in log
assert log.index("[handoff] map_preflight=ok") < log.index("[handoff] abi=6") < log.index("[progress] completed=0/7")

# Wire-decoded firmware snapshot must agree with the subsequent discovery log.
snap = re.findall(r"\[handoff\] firmware_wire=ok bytes=112 vendor_bytes=(\d+) revision=(0x[0-9a-f]{8}) tables=(\d+) acpi_guid=([12]) rsdp=(0x[0-9a-f]+) smbios_guid=([23]) entry=(0x[0-9a-f]+)",log)
assert len(snap)==1,snap
vendor_len,rev,count,acpi,rsdp,smbios,entry=snap[0]
assert 0<int(vendor_len)<=64 and int(count)>0
assert re.search(rf"\[firmware\] vendor=\[.+?\] revision={rev} tables={count} truncated=false",log)
assert f"[tables] scanned={min(int(count),4096)} acpi_guid={acpi} rsdp={rsdp} smbios_guid={smbios} entry={entry}" in log
assert log.index("[handoff] abi=6") < log.index("[handoff] firmware_wire=ok") < log.index("[progress] completed=0/7")

# The reconstructed framebuffer must agree with the actual QEMU screen.
fb = re.findall(r"\[handoff\] framebuffer_wire=ok bytes=64 width=(\d+) height=(\d+) pitch=(\d+) format=(RGBX|BGRX|MASK32|MASK16) used_bytes=(\d+)",log)
assert len(fb)==1,fb
width,height,pitch,fmt,used=fb[0]
assert (int(width),int(height)) == im.size
assert (fmt,pitch)==layout.groups()
assert int(used)==int(pitch)*int(height)*(2 if fmt=="MASK16" else 4)
assert log.index("[handoff] firmware_wire=ok") < log.index("[handoff] framebuffer_wire=ok") < log.index("[progress] completed=0/7")

# Entry v1 is a separate ABI from the v5 wire packet. The published address
# must be 16-byte aligned, match the consumed address, and not overlap the map.
published=re.findall(r"\[entry\] published addr=(0x[0-9a-f]+) bytes=3384 version=1",log)
consumed=re.findall(r"\[entry\] entry_wire=ok addr=(0x[0-9a-f]+) bytes=3384 version=1 abi=win64 storage=image-static consumed",log)
assert len(published)==1 and published==consumed,(published,consumed)
packet_addr=int(published[0],16)
assert packet_addr>0 and packet_addr%16==0
map_start=int(map_addr,16)
assert packet_addr+3384<=map_start or packet_addr>=map_start+int(capacity)
assert log.index("[handoff] map_preflight=ok") < log.index("[entry] published") < log.index("[entry] entry_wire=ok") < log.index("[handoff] abi=6")

# The BSP must switch from the firmware stack into the independent static
# 256 KiB range, including the reserved low canary page.
switch = re.findall(r"\[stack\] switch firmware_rsp=(0x[0-9a-f]+) base=(0x[0-9a-f]+) top=(0x[0-9a-f]+) bytes=262144 guard_bytes=4096 owner=image-static",log)
live = re.findall(r"\[stack\] kernel_rsp=(0x[0-9a-f]+) base=(0x[0-9a-f]+) top=(0x[0-9a-f]+) guard=ok aligned=true",log)
end = re.findall(r"\[stack\] final_rsp=(0x[0-9a-f]+) guard=ok aligned=true",log)
assert len(switch)==len(live)==len(end)==1,(switch,live,end)
old,base,top=map(lambda x:int(x,16),switch[0])
new,lo,hi=map(lambda x:int(x,16),live[0])
final=int(end[0],16)
assert base%4096==0 and top-base==262144 and (base,top)==(lo,hi)
assert old>0 and not base<=old<top
assert all(base+4096<=sp<top and sp%16==0 for sp in (new,final))
assert top<=packet_addr or base>=packet_addr+3384
assert top<=map_start or base>=map_start+int(capacity)
assert "[stack] identity_pages=64/64 retained=true" in log
assert log.index("[entry] published") < log.index("[stack] switch") < log.index("[stack] kernel_rsp") < log.index("[entry] entry_wire=ok")
assert log.index("[stack] identity_pages=64/64") < log.index("[pmm] allocated=2") < log.index("[stack] final_rsp") < log.index("VEYRA_PART00087_READY")

# All live boot objects must be individually retained and mutually disjoint.
# Cross-check the registered sizes and addresses with existing runtime logs.
registered=re.findall(r"\[resources\] region=(\w+) start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) bytes=(\d+) alignment=(\d+) owner=image-static",log)
expected={"map":(131072,8),"entry":(3392,16),"stack":(262144,4096),"heap":(65536,4096),
          "emergency":(16384,16),"idt":(4096,16),"gdt":(40,8),"tss":(104,1),"page_tables":(262144,4096),"recovery":(4096,4096),"recovery_stack":(65536,4096)}
assert len(registered)==len(expected)
objects={}
for name,begin,finish,n,alignment in registered:
    a,b=int(begin,16),int(finish,16)
    n,alignment=int(n),int(alignment)
    assert name in expected and name not in objects
    assert (n,alignment)==expected[name] and a>0 and a%alignment==0 and b-a==n
    objects[name]=(a,b)
ordered=sorted(objects.values())
assert all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:]))
assert objects["map"]==(map_start,map_start+int(capacity))
assert objects["entry"][0]==packet_addr
assert objects["stack"]==(base,top)
estack=re.search(r"\[stack\] emergency base=(0x[0-9a-f]+) top=(0x[0-9a-f]+) bytes=16384 TSS size=104 active=true",log)
assert estack and objects["emergency"]==tuple(int(v,16) for v in estack.groups())
tables=re.search(r"\[descriptor\] GDT base=(0x[0-9a-f]+) limit=39 IDT base=(0x[0-9a-f]+) limit=4095 entries=256",log)
assert tables and objects["gdt"][0]==int(tables[1],16) and objects["idt"][0]==int(tables[2],16)
total=sum(n for n,alignment in expected.values())
assert f"[resources] retention=ok regions=11 bytes={total} overlaps=none" in log
plan=re.search(r"\[pmm\] regions=(\d+) pages=",log)
assert plan and f"[resources] free_plan=ok regions={plan[1]} protected=11 bytes={total}" in log
assert log.index("[resources] retention=ok") < log.index("[progress] completed=0/7")
assert log.index("[resources] free_plan=ok") < log.index("[pmm] allocated=2") < log.index("[heap] capacity=")

# Independently reconstruct the page union from exact resource intervals.
page=4096
rounded=sorted((a//page*page,(b+page-1)//page*page) for a,b in objects.values())
union=[]
for a,b in rounded:
    if union and a<=union[-1][1]:
        union[-1]=(union[-1][0],max(union[-1][1],b))
    else:
        union.append((a,b))
reported=re.findall(r"\[reservations\] range start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) pages=(\d+)",log)
assert [(int(a,16),int(b,16)) for a,b,n in reported]==union
assert all(int(n)==(int(b,16)-int(a,16))//page for a,b,n in reported)
pages_reserved=sum((b-a)//page for a,b in union)
claims=sum((b-a)//page for a,b in rounded)
reserved_bytes=pages_reserved*page
summary=f"[reservations] merged={len(union)} unique_pages={pages_reserved} duplicate_claims={claims-pages_reserved} reserved_bytes={reserved_bytes} slack_bytes={reserved_bytes-total} retained=true"
assert summary in log
assert f"[reservations] free_plan=ok protected_pages={pages_reserved}" in log
allocated=re.search(r"\[pmm\] allocated=2 a=(0x[0-9a-f]+) b=(0x[0-9a-f]+) remaining=\d+",log)
assert allocated
assert all(not any(a<=int(p,16)<b for a,b in union) for p in allocated.groups())
protected=re.search(r"\[reservations\] allocated_outside=true protected_free=rejected addr=(0x[0-9a-f]+)",log)
assert protected and int(protected[1],16)==union[0][0]
assert log.index("[resources] retention=ok") < log.index("[reservations] merged=") < log.index("[progress] completed=0/7")
assert log.index("[reservations] free_plan=ok") < log.index("[reservations] allocated_outside=true") < log.index("[pmm] allocated=2")

# Loaded Image Protocol extent is compared against the actual PE SizeOfImage;
# verify code entry points and all exact objects and rounded reservations.
captured=re.findall(r"\[image\] captured base=(0x[0-9a-f]+) bytes=(\d+) code_type=1 data_type=2 protocol=0x1000",log)
loaded=re.findall(r"\[image\] validated base=(0x[0-9a-f]+) end=(0x[0-9a-f]+) page_end=(0x[0-9a-f]+) bytes=(\d+) pages=(\d+) object_pages=(\d+) additional_pages=(\d+) loader_ip=(0x[0-9a-f]+) kernel_ip=(0x[0-9a-f]+) retained=true",log)
assert len(captured)==len(loaded)==1,(captured,loaded)
ib,ie,ipe,n,np,op,extra,li,ki=loaded[0]
ib,ie,ipe,n,np,op,extra,li,ki=(int(v,0) for v in loaded[0])
assert captured[0]==(hex(ib),str(n))
assert ib>0 and ib%page==0 and ie==ib+n and ipe==(ie+page-1)//page*page
assert np==(ipe-ib)//page and op==pages_reserved and extra==np-op and extra>0
assert all(ib<=a<b<=ie for a,b in objects.values())
assert all(ib<=a<b<=ipe for a,b in union)
assert ib<=li<ie and ib<=ki<ie and li!=ki
pe=re.search(r"^SizeOfImage\s+([0-9a-fA-F]+)",Path("out/layout.txt").read_text(),re.M)
assert pe and n==int(pe[1],16),(n,pe)
assert all(not ib<=int(p,16)<ipe for p in allocated.groups())
assert f"[image] free_plan=ok pages={np}" in log
assert f"[image] allocated_outside=true image_free=rejected addr={ib:#x}" in log
assert log.index("[image] captured") < log.index("[handoff] map_preflight=ok") < log.index("[image] validated") < log.index("[progress] completed=0/7")
assert log.index("[image] free_plan=ok") < log.index("[image] allocated_outside=true") < log.index("[pmm] allocated=2")

# Every 4 KiB image subpage is translated. Leaf counters count covered
# subpages (not distinct page-table leaves) and must sum to the PE extent.
coverage=re.findall(r"\[paging\] image start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) identity_pages=(\d+)/(\d+) leaf4k=(\d+) leaf2m=(\d+) leaf1g=(\d+) levels=([45]) retained=true",log)
assert len(coverage)==1,coverage
ms,me,checked,requested,l4,l2,l1,levels=(int(v,0) for v in coverage[0])
assert (ms,me)==(ib,ipe) and checked==requested==np and l4+l2+l1==np
assert all(int(re.search(rf"\[paging\] {area} .* levels=([45])",log)[1])==levels for area in ("code","stack"))
assert log.index("[image] free_plan=ok") < log.index("[stack] identity_pages=64/64") < log.index("[paging] image start=") < log.index("[pmm] regions=") < log.index("[pmm] allocated=2")

# Physical table frames visited during image walks are unique, sorted,
# UEFI-owned, distinct from the image, and include the actual CR3 root.
table_rows=re.findall(r"\[paging\] table_frame base=(0x[0-9a-f]+) uefi_type=(\d+)",log)
table_info=re.findall(r"\[paging\] table_inventory root=(0x[0-9a-f]+) frames=(\d+) entry_reads=(\d+) bytes=(\d+) scope=image retained=true",log)
assert len(table_info)==1
rt,tf,reads,tbytes=(int(v,0) for v in table_info[0])
root=int(re.search(r"CR3=(0x[0-9a-f]+)",log)[1],16)&0x000f_ffff_ffff_f000
assert rt==root and 2<=tf<=256 and tbytes==tf*page
addresses=[int(a,16) for a,k in table_rows]
assert len(addresses)==tf and addresses==sorted(set(addresses)) and root in addresses
assert all(a>=page and a%page==0 and a<1<<47 and not ib<=a<ipe for a in addresses)
assert all(1<=int(k)<=6 for a,k in table_rows)
assert reads==l4*levels+l2*(levels-1)+l1*(levels-2) and reads>=tf
assert all(int(p,16) not in addresses for p in allocated.groups())
assert f"[paging] table_free_plan=ok frames={tf}" in log
assert f"[paging] table_allocated_outside=true table_free=rejected frames={tf}" in log
assert log.index("[paging] image start=") < log.index("[paging] table_inventory root=") < log.index("[paging] table_free_plan=ok") < log.index("[pmm] regions=")
assert log.index("[paging] table_allocated_outside=true") < log.index("[pmm] allocated=2")

# Census of all present branches. Counts are unique-table slot counts;
# a same-level shared table is scanned once, not once per incoming link.
hier_rows=re.findall(r"\[paging\] hierarchy_frame base=(0x[0-9a-f]+) uefi_type=(\d+) level=([1-5])",log)
hier_info=re.findall(r"\[paging\] hierarchy root=(0x[0-9a-f]+) frames=(\d+) image_frames=(\d+) extra=(\d+) slots=(\d+) absent=(\d+) links=(\d+) shared=(\d+) leaf4k=(\d+) leaf2m=(\d+) leaf1g=(\d+) bytes=(\d+) levels=([45]) retained=true",log)
assert len(hier_info)==1
hr,hf,imf,ex,slots,absent,links,shared,h4,h2,h1,hbytes,hl=(int(v,0) for v in hier_info[0])
assert hr==root and hl==levels and imf==tf and ex==hf-tf and tf<=hf<=8192 and hbytes==hf*page
ha=[int(a,16) for a,k,l in hier_rows]
assert len(ha)==hf and ha==sorted(set(ha)) and root in ha and set(addresses)<=set(ha)
assert all(a>=page and a%page==0 and a<1<<47 and not ib<=a<ipe for a in ha)
assert all(1<=int(k)<=6 and 1<=int(l)<=levels for a,k,l in hier_rows)
hkind={int(a,16):int(k) for a,k,l in hier_rows}
assert all(hkind[int(a,16)]==int(k) for a,k in table_rows)
assert any(int(a,16)==root and int(l)==levels for a,k,l in hier_rows)
assert sum(int(l)==levels for a,k,l in hier_rows)==1
assert slots==hf*512==absent+links+h4+h2+h1 and links==hf-1+shared
assert h4+h2+h1>0
assert all(int(p,16) not in ha for p in allocated.groups())
assert f"[paging] hierarchy_free_plan=ok frames={hf}" in log
assert f"[paging] hierarchy_allocated_outside=true hierarchy_free=rejected frames={hf}" in log
assert log.index("[paging] table_free_plan=ok") < log.index("[paging] hierarchy root=") < log.index("[paging] hierarchy_free_plan=ok") < log.index("[pmm] regions=")
assert log.index("[paging] hierarchy_allocated_outside=true") < log.index("[pmm] allocated=2")

# Effective permissions are evaluated for all image subpages before PMM.
controls=re.findall(r"\[paging\] permission_controls wp=(true|false) nxe=(true|false) smep=(true|false) smap=(true|false) ac=(true|false) pke=(true|false) pks=(true|false) rflags=(0x[0-9a-f]+)",log)
assert len(controls)==1
wp,nxe,smep,smap,ac,pke,pks=(v=="true" for v in controls[0][:7])
cr0,cr3,cr4,efer=(int(v,16) for v in re.search(r"CR0=(0x[0-9a-f]+) CR3=(0x[0-9a-f]+) CR4=(0x[0-9a-f]+) EFER=(0x[0-9a-f]+)",log).groups())
assert (wp,nxe,smep,smap,ac,pke,pks)==tuple(bool(v) for v in (cr0&(1<<16),efer&(1<<11),cr4&(1<<20),cr4&(1<<21),int(controls[0][7],16)&(1<<18),cr4&(1<<22),cr4&(1<<24)))
assert not pke and not pks
perm=re.findall(r"\[paging\] permissions pages=(\d+) pte_write=(\d+) user=(\d+) executable=(\d+) nx=(\d+) writable_executable=(\d+) supervisor_read=(\d+) supervisor_write=(\d+) supervisor_exec=(\d+) user_write=(\d+) user_exec=(\d+)",log)
assert len(perm)==1
pn,pw,pu,px,pnx,pwx,sr,sw,sx,uw,ux=map(int,perm[0])
assert pn==np and px+pnx==pn and all(0<=v<=pn for v in (pw,pu,px,pnx,pwx,sr,sw,sx,uw,ux))
assert max(0,pw+px-pn)<=pwx<=min(pw,px)
assert max(0,pu+pw-pn)<=uw<=min(pu,pw)
assert max(0,pu+px-pn)<=ux<=min(pu,px)
assert sr==(pn-pu if smap and not ac else pn)
assert sw==(pw-uw if wp and smap and not ac else pw if wp else sr)
assert sx==px-(ux if smep else 0)
assert nxe or pnx==0
roles=re.findall(r"\[paging\] permission_roles=ok code_pages=(\d+) data_pages=(\d+) stack_pages=(\d+) heap_pages=(\d+)",log)
assert len(roles)==1
cp,dp,sp,hp=map(int,roles[0])
assert cp==len({li//page,ki//page}) and (dp,sp,hp)==(80,64,16) and cp<=sx and dp<=sw
assert log.index("[paging] hierarchy_free_plan=ok") < log.index("[paging] permission_controls") < log.index("[paging] permissions pages=") < log.index("[paging] permission_roles=ok") < log.index("[pmm] regions=")

# Cross-check the runtime PE section inventory against the actual EFI file
# (objdump's displayed .data size omits its large zero-filled virtual tail).
import struct
efi=Path("out/BOOTX64.EFI").read_bytes()
off=struct.unpack_from("<I",efi,60)[0]
assert efi[:2]==b"MZ" and efi[off:off+4]==b"PE\0\0"
mach,count=struct.unpack_from("<HH",efi,off+4)
opt=off+24
optn=struct.unpack_from("<H",efi,off+20)[0]
assert mach==0x8664 and struct.unpack_from("<H",efi,opt)[0]==0x20b
entry_rva=struct.unpack_from("<I",efi,opt+16)[0]
img_bytes,hdr_bytes=struct.unpack_from("<II",efi,opt+56)
assert img_bytes==n and li-ib==entry_rva
pe_rows=re.findall(r"\[pe\] section name=([.a-zA-Z0-9_$]+) rva=(0x[0-9a-f]+) virtual_bytes=(\d+) raw_bytes=(\d+) page_end=(0x[0-9a-f]+) flags=(0x[0-9a-f]+) role=(rx|rw|ro)",log)
assert len(pe_rows)==count
by_rva={0:"header"}
roles_by_section=[]
for i,row in enumerate(pe_rows):
    name,v,r,raw,_,_,_,_,_,fl=struct.unpack_from("<8sIIIIIIHHI",efi,opt+optn+i*40)
    name=name.rstrip(b"\0").decode("ascii")
    role={0x60000000:"rx",0x40000000:"ro",0xc0000000:"rw"}[fl&0xe0000000]
    end=r+((max(v,raw)+4095)//4096)*4096
    assert row==(name,hex(r),str(v),str(raw),hex(end),f"0x{fl:08x}",role),row
    roles_by_section.append((r,r+v,role))
    for va in range(r,end,page):
        assert va not in by_rva
        by_rva[va]=role
assert all(any(r<=a-ib<b-ib<=end and role=="rw" for r,end,role in roles_by_section) for a,b in objects.values())
assert all(any(r<=ip-ib<end and role=="rx" for r,end,role in roles_by_section) for ip in (li,ki))
assert f"[pe] validated sections={count} image_bytes={img_bytes} header_bytes={hdr_bytes} entry_rva={entry_rva:#x} entry_roles=ok resources=11" in log
from collections import Counter
expected=Counter(by_rva.get(rva,"gap") for rva in range(0,img_bytes,page))
audit=re.findall(r"\[pe\] access role=(header|rx|ro|rw|gap) pages=(\d+) read=(\d+) write=(\d+) execute=(\d+) user=(\d+) excess_read=(\d+) excess_write=(\d+) excess_execute=(\d+) mismatch=(\d+)",log)
assert [r[0] for r in audit]==["header","rx","ro","rw","gap"]
sums=[0]*9
for role,*raw_counts in audit:
    vals=list(map(int,raw_counts))
    p,rd,wr,ex,usr,er,ew,ee,mm=vals
    assert p==expected[role] and all(0<=v<=p for v in vals)
    assert role=="gap" or rd==p
    assert role!="rw" or wr==p
    assert role!="rx" or ex==p
    assert (er,ew,ee)==(rd if role=="gap" else 0,wr if role!="rw" else 0,ex if role!="rx" else 0)
    assert max(er,ew,ee,usr)<=mm<=min(p,er+ew+ee+usr)
    sums=[a+b for a,b in zip(sums,vals)]
assert sums[:5]==[np,sr,sw,sx,pu]
assert f"[pe] access_audit=ok pages={np} mismatch={sums[-1]} policy=diagnostic" in log
assert log.index("[paging] permission_roles=ok") < log.index("[pe] validated") < log.index("[pe] access_audit=ok") < log.index("[pmm] regions=")

# Independently reconstruct the complete coalesced protection plan from
# the actual PE file, using the absolute loaded addresses from the guest.
target_map={"header":"ro","ro":"ro","rx":"rx","rw":"rw","gap":"none"}
bits={"ro":0x8000000000000001,"rx":1,"rw":0x8000000000000003,"none":0}
# Only the first full BSP stack page is omitted. The PE file and the
# physical reservation still describe its actual writable storage.
guard_base,guard_top=objects["stack"]
guard_end=guard_base+page
rs_base,rs_top=objects["recovery_stack"]
rs_floor=rs_base+page
assert rs_top-rs_base==16*page and all(by_rva[v-ib]=="rw" for v in range(rs_base,rs_top,page))
assert any(a<=rs_base<rs_top<=z for a,z in union)
assert by_rva[guard_base-ib]=="rw" and guard_top-guard_base==64*page
assert any(a<=guard_base<guard_end<=z for a,z in union)
assert all(not(a<guard_end and guard_base<z) for name,(a,z) in objects.items() if name!="stack")
target_ranges=[]
for rva in range(0,img_bytes,page):
    pol=target_map[by_rva.get(rva,"gap")]
    start=ib+rva
    if start in (guard_base,rs_base):pol="none"
    if target_ranges and target_ranges[-1][2]==pol:
        a,_,p=target_ranges[-1]
        target_ranges[-1]=(a,start+page,p)
    else:
        target_ranges.append((start,start+page,pol))
plan_rows=re.findall(r"\[protection\] range start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) pages=(\d+) policy=(rx|rw|ro|none) leaf_permissions=(0x[0-9a-f]+)",log)
assert len(plan_rows)==len(target_ranges)<=38
plan_counts=Counter()
for row,(a,b,pol) in zip(plan_rows,target_ranges):
    assert row==(hex(a),hex(b),str((b-a)//page),pol,f"0x{bits[pol]:016x}"),row
    plan_counts[pol]+=(b-a)//page
assert sum(plan_counts.values())==np
assert all(any(a<=ip<b and pol=="rx" for a,b,pol in target_ranges) for ip in (li,ki))
assert any(a<=guard_base<guard_end<=b and pol=="none" for a,b,pol in target_ranges)
assert all(any(a<=(start+page if name in ("stack","recovery_stack") else start)<end<=b and pol=="rw" for a,b,pol in target_ranges) for name,(start,end) in objects.items())
plan_summary=f"[protection] plan=ok ranges={len(target_ranges)} pages={np} rx={plan_counts['rx']} ro={plan_counts['ro']} rw={plan_counts['rw']} unmapped={plan_counts['none']} entry_points=2 resources=11 supervisor_only=true wx=0 wp={str(wp).lower()} nxe={str(nxe).lower()} applied=false"
assert log.count(plan_summary)==1
assert log.index("[pe] access_audit=ok") < log.index("[protection] range start=") < log.index("[protection] plan=ok") < log.index("[pmm] regions=")

# Recreate every detached leaf and non-leaf word independently. The mask
# must match the guest's CPUID width and the words may not contain extra
# flags or addresses outside that physical width.
fmt=re.findall(r"\[pte\] format max_extended=(0x[0-9a-f]+) addr_eax=(0x[0-9a-f]+) nx_edx=(0x[0-9a-f]+) physical_bits=(\d+) address_mask=(0x[0-9a-f]+) nx_supported=(true|false) nxe=(true|false)",log)
assert len(fmt)==1
ext,addr_eax,nx_edx,width,mask=(int(v,0) for v in fmt[0][:5])
assert ext>=0x80000008 and 32<=width<=52 and width==addr_eax&255
assert mask==((1<<width)-1)&~4095
assert (fmt[0][5]=="true")==bool(nx_edx&(1<<20))
assert (fmt[0][6]=="true")==nxe
assert re.search(r"\[cpu\] SSE=.* NX=(true|false)",log)[1]==fmt[0][5]
assert fmt[0][5:]==("true","true")
def pte_digest(pairs):
    h=0xcbf29ce484222325
    for a,w in pairs:
        for b in a.to_bytes(8,"little")+w.to_bytes(8,"little"):
            h=((h^b)*0x100000001b3)&((1<<64)-1)
    return h
leaf_rows=re.findall(r"\[pte\] leaf_range start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) policy=(rx|rw|ro|none) pages=(\d+) first=(0x[0-9a-f]+) last=(0x[0-9a-f]+) digest=(0x[0-9a-f]+)",log)
assert len(leaf_rows)==len(target_ranges)
all_leaves=[]
for row,(a,b,pol) in zip(leaf_rows,target_ranges):
    pairs=[]
    for va in range(a,b,page):
        assert va&~mask==0
        w=0 if pol=="none" else va|bits[pol]
        pairs.append((va,w))
    all_leaves.extend(pairs)
    assert row==(hex(a),hex(b),pol,str(len(pairs)),f"0x{pairs[0][1]:016x}",f"0x{pairs[-1][1]:016x}",f"0x{pte_digest(pairs):016x}"),row
assert all(a!=0 and a&~mask==0 for a in ha)
links=[(a,a|3) for a in ha]
encoded_present=sum(bool(w&1) for _,w in all_leaves)
assert len(all_leaves)==np and encoded_present==np-plan_counts["none"]
summary=f"[pte] encode=ok leaf_words={np} present={encoded_present} absent={np-encoded_present} table_samples={len(links)} leaf_digest=0x{pte_digest(all_leaves):016x} table_digest=0x{pte_digest(links):016x} nonleaf_flags=0x3 active=false"
assert log.count(summary)==1
assert log.index("[protection] plan=ok") < log.index("[pte] format") < log.index("[pte] leaf_range") < log.index("[pte] encode=ok") < log.index("[pmm] regions=")

# Page-table backing is an exact image-owned RW allocation, not part of
# the currently active hierarchy, and all 64 frames must be rejected by PMM.
ab,ae=objects["page_tables"]
arena_frames=list(range(ab,ae,page))
assert len(arena_frames)==64 and ae-ab==262144
assert all(a&~mask==0 and a not in ha and a not in addresses for a in arena_frames)
assert all(not ab<=int(p,16)<ae for p in allocated.groups())
assert any(a<=ab<ae<=b and pol=="rw" for a,b,pol in target_ranges)
assert any(a<=ab<ae<=b for a,b in union)
assert log.count(f"[arena] validated base={ab:#x} end={ae:#x} pages=64 bytes=262144 root_candidate={ab:#x} owner=image-static disjoint=true retained=true identity=true writable=true excluded=true")==1
assert log.count(f"[arena] empty=ok words=32768 pages=64 cr3_before={cr3:#x} cr3_after={cr3:#x} active=false")==1
assert log.count("[arena] pmm_exclusion=ok frames=64")==1
assert log.index("[pte] encode=ok") < log.index("[arena] validated") < log.index("[arena] empty=ok") < log.index("[pmm] regions=") < log.index("[arena] pmm_exclusion=ok") < log.index("[pmm] allocated=2")

# Independently construct a full 64-frame arena from the actual PE image
# and address width. All absent slots (including unallocated frames) count
# in the digest. The reference builder is indexed by the virtual prefixes,
# rather than following in-memory links or guest allocation metadata.
depth=5 if cr4&(1<<12) else 4
slots=[[0]*512 for _ in range(64)]
prefix_to_frame={(depth,0):0}
levels=[0]*5
levels[depth-1]=1
for va,w in all_leaves:
    if w==0: continue
    for level in range(depth,1,-1):
        parent_prefix=va>>(12+9*level)
        child_prefix=va>>(12+9*(level-1))
        parent=prefix_to_frame[(level,parent_prefix)]
        key=(level-1,child_prefix)
        if key not in prefix_to_frame:
            child=len(prefix_to_frame)
            assert child<64
            prefix_to_frame[key]=child
            levels[level-2]+=1
            index=(va>>(12+9*(level-1)))&511
            assert slots[parent][index]==0
            slots[parent][index]=(ab+child*page)|3
    frame=prefix_to_frame[(1,va>>21)]
    index=(va>>12)&511
    assert slots[frame][index]==0
    slots[frame][index]=w
used=len(prefix_to_frame)
arena_digest=pte_digest((ab+f*page+i*8,w) for f,ts in enumerate(slots) for i,w in enumerate(ts))
assert log.count(f"[fresh] built root={ab:#x} levels={depth} tables={used} links={used-1} leaves={encoded_present} unused={64-used} l1={levels[0]} l2={levels[1]} l3={levels[2]} l4={levels[3]} l5={levels[4]} slots=32768 digest=0x{arena_digest:016x} active=false")==1
assert log.count(f"[fresh] readback=ok present={encoded_present} absent={np-encoded_present} digest=0x{pte_digest(all_leaves):016x} cr3_before={cr3:#x} cr3_after={cr3:#x} image_only=true active=false")==1
assert log.index("[arena] empty=ok") < log.index("[fresh] built") < log.index("[fresh] readback=ok") < log.index("[pmm] regions=")

# Independently cross-check the raw census against the reference table words
# and PE plan. Only present leaves contribute to the ordered census digest.
present_digest=pte_digest((va,w) for va,w in all_leaves if w)
zeros=64*512-(used-1)-encoded_present
audit_line=f"[audit] census=ok root={ab:#x} levels={depth} tables={used} links={used-1} leaves={encoded_present} unused={64-used} zero_slots={zeros} rx={plan_counts['rx']} ro={plan_counts['ro']} rw={plan_counts['rw']} absent={np-encoded_present} present_digest=0x{present_digest:016x} arena_digest=0x{arena_digest:016x} exact=true raw=true cr3_before={cr3:#x} cr3_after={cr3:#x} active=false"
assert log.count(audit_line)==1
assert log.index("[fresh] readback=ok") < log.index("[audit] census=ok") < log.index("[pmm] regions=")
# Check the framebuffer span against the trusted GOP capture and independently
# recompute the rounded range, selector totals and PAT selection bitset.
captures=re.findall(r"\[handoff\] gop_capture base=(0x[0-9a-f]+) used_bytes=(\d+) aperture_bytes=(\d+) trusted=true",log)
assert len(captures)==1
fbase,fused,fcap=(int(v,0) for v in captures[0])
fend=fbase+fused
fpageend=(fend+4095)&~4095
fpages=(fpageend-fbase)//4096
assert fused==int(fb[0][-1]) and fbase>0 and fbase%4096==0
assert 0<fpages<=16384 and fpageend<=fbase+fcap<=min(1<<int(addr_eax&255),1<<(47 if depth==4 else 56))
assert log.count(f"[fbmap] span base={fbase:#x} used_end={fend:#x} aperture_end={fbase+fcap:#x} page_start={fbase:#x} page_end={fpageend:#x} pages={fpages} used_bytes={fused} aperture_bytes={fcap} tail_padding={fpageend-fend}")==1
assert fpageend<=ib or fbase>=ipe
assert all(not fbase<=a<fpageend for a in ha)
assert all(not fbase<=int(a,16)<fpageend for a in allocated.groups())
owners=re.findall(r"\[fbmap\] ownership=ok mmio=(\d+) reserved=(\d+) unlisted=(\d+) cache_caps=(0x[0-9a-f]+) image_disjoint=true pmm_excluded=true inherited_disjoint=true trusted_gop=true",log)
assert len(owners)==1
mmio,reserved,unlisted,caps=(int(v,0) for v in owners[0])
assert mmio+reserved+unlisted==fpages and 0<=caps<=31
cache=re.findall(r"\[fbmap\] cache cpuid_edx=(0x[0-9a-f]+) pat_supported=(true|false) pat_raw=(0x[0-9a-f]+) mtrr_supported=(true|false) cd=(true|false) nw=(true|false) effective=unresolved",log)
assert len(cache)==1
edx,haspat,raw,hasmtrr,cd,nw=cache[0]
edx,raw=int(edx,16),int(raw,16)
assert (haspat=="true")==bool(edx&(1<<16) and edx&(1<<5))
assert (hasmtrr=="true")==bool(edx&(1<<12) and edx&(1<<5))
assert (cd=="true")==bool(cr0&(1<<30)) and (nw=="true")==bool(cr0&(1<<29))
pats=raw.to_bytes(8,"little")
assert all(v in (0,1,4,5,6,7) for v in pats)
coverage=re.findall(r"\[fbmap\] coverage=ok pages=(\d+) leaf4k=(\d+) leaf2m=(\d+) leaf1g=(\d+) selectors=([0-9,]+) pat_types=(0x[0-9a-f]+) identity=true supervisor_rw=true target=rw-nx-supervisor cache_pending=true cr3_before=(0x[0-9a-f]+) cr3_after=(0x[0-9a-f]+) applied=false",log)
assert len(coverage)==1
count,l4,l2,l1,sel,types,before,after=coverage[0]
selectors=list(map(int,sel.split(",")))
assert int(count)==fpages==int(l4)+int(l2)+int(l1)==sum(selectors) and len(selectors)==8
assert int(before,16)==cr3==int(after,16)
if haspat=="true":
    expected_mask=sum(1<<v for v in set(pats[i] for i,n in enumerate(selectors) if n))
else:
    assert raw==0 and sum(selectors[4:])==0
    expected_mask=0
assert int(types,16)==expected_mask
assert log.index("[handoff] framebuffer_wire=ok") < log.index("[handoff] gop_capture") < log.index("[audit] census=ok") < log.index("[fbmap] span") < log.index("[fbmap] ownership=ok") < log.index("[fbmap] cache ") < log.index("[fbmap] coverage=ok") < log.index("[pmm] regions=")

# Reconstruct the architectural MTRR snapshot and independently classify
# each complete inherited leaf, including its non-framebuffer tail.
support=re.findall(r"\[mtrr\] support=(true|false) physical_bits=(\d+) vendor=([0-9a-f]{24}) bsp_only=true",log)
assert len(support)==1 and support[0][:2]==(hasmtrr,str(width))
summary=re.findall(r"\[mtrr\] framebuffer=checked pages=(\d+) leaves=(\d+) uc=(\d+) wc=(\d+) wt=(\d+) wp=(\d+) wb=(\d+) unresolved=(\d+) candidate_selector=(\d+) candidate_type=(\d+) model=architectural-subset bsp_only=true cr3_before=(0x[0-9a-f]+) cr3_after=(0x[0-9a-f]+) applied=false",log)
assert len(summary)==1
raw_rows=re.findall(r"\[mtrr\] msr index=(0x[0-9a-f]+) value=(0x[0-9a-f]+)",log)
raw_regs={int(i,16):int(v,16) for i,v in raw_rows}
assert len(raw_regs)==len(raw_rows),raw_rows
leaf_rows=re.findall(r"\[mtrr\] leaf start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) size=(\d+) used_pages=(\d+) selector=(\d+) mtrr_type=(\d+) pat_type=(\d+) effective_type=(\d+)",log)
totals={t:0 for t in (0,1,4,5,6,255)}
active_selectors=set()
if hasmtrr=="true":
    capability=raw_regs[0xfe]
    default=raw_regs[0x2ff]
    var_count=capability&255
    assert var_count<=40
    fixed_cap=bool(capability&0x100)
    wc_cap=bool(capability&0x400)
    fixed_on=bool(default&0x400)
    enabled=bool(default&0x800)
    def_type=default&255
    allowed={0,4,5,6}|({1} if wc_cap else set())
    assert default&~0xcff==0 and def_type in allowed and (not fixed_on or fixed_cap)
    fixed_msrs=[0x250,0x258,0x259,*range(0x268,0x270)] if fixed_cap else []
    assert list(raw_regs)==[0xfe,0x2ff,*fixed_msrs,*range(0x200,0x200+2*var_count)]
    fixed_values=[]
    if fixed_cap:
        # Expand fixed regions into explicit address intervals, independent
        # of the guest's bit-indexing routine.
        for i,k in enumerate(fixed_msrs):
            base,step=(0,65536) if i==0 else ((0x80000+(i-1)*0x20000,16384) if i<3 else (0xc0000+(i-3)*0x8000,4096))
            for j,t in enumerate(raw_regs[k].to_bytes(8,"little")):
                if enabled and fixed_on: assert t in allowed
                fixed_values.append((base+j*step,base+(j+1)*step,t))
    vars=[]
    limit=1<<width
    addr_mask=(limit-1)&~4095
    for i in range(var_count):
        b,m=(raw_regs[0x200+2*i+j] for j in (0,1))
        if not m&0x800: continue
        assert b&~(addr_mask|255)==0 and m&~(addr_mask|0x800)==0
        start=b&addr_mask
        length=limit-(m&addr_mask)
        assert length>=4096 and length&(length-1)==0 and start%length==0 and start+length<=limit
        typ=b&255
        assert typ in allowed
        vars.append((start,start+length,typ))
    actual_vars=[tuple(int(v,0) for v in x) for x in re.findall(r"\[mtrr\] variable start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) type=(\d+)",log)]
    assert actual_vars==vars
    def tf(x):return str(x).lower()
    expected=f"[mtrr] snapshot=ok cap={capability:#x} default_raw={default:#x} enabled={tf(enabled)} fixed_supported={tf(fixed_cap)} fixed_enabled={tf(fixed_on)} wc_supported={tf(wc_cap)} default_type={def_type} variable_count={var_count} valid_count={len(vars)}"
    assert log.count(expected)==1
    def mtrr_at(a):
        if not enabled:return 0
        if fixed_on and a<0x100000:
            return next(t for b,e,t in fixed_values if b<=a<e)
        found={t for b,e,t in vars if b<=a<e}
        if not found:return def_type
        if 0 in found:return 0
        if len(found)==1:return next(iter(found))
        return 4 if found=={4,6} else 255
    cursor=fbase
    selector_counts=[0]*8
    leaf_size_counts={4096:0,0x200000:0,0x40000000:0}
    assert leaf_rows
    for row in leaf_rows:
        a,b,sz,n,sel,mt,pt,eff=(int(v,0) for v in row)
        assert sz in leaf_size_counts and a%sz==0 and a+sz==b<=limit and a<=cursor<b and a==cursor&~(sz-1)
        next_cursor=min(fpageend,b)
        assert 0<n==(next_cursor-cursor)//4096
        cursor=next_cursor
        assert sel in range(8)
        selector_counts[sel]+=n
        active_selectors.add(sel)
        leaf_size_counts[sz]+=n
        boundaries={a}|{x for s,e,t in (vars+fixed_values if fixed_on else vars) for x in (s,e) if a<x<b}
        resolved={mtrr_at(x) for x in boundaries}
        expected_mt=255 if 255 in resolved else 254 if len(resolved)>1 else next(iter(resolved))
        expected_pt=pats[sel] if haspat=="true" else 255
        expected_eff=255
        if cd==nw=="false" and expected_mt in allowed and expected_pt!=255:
            if expected_pt==6: expected_eff=expected_mt
            elif expected_pt==expected_mt or (expected_mt==6 and expected_pt in (1,4,5)):expected_eff=expected_pt
        assert (mt,pt,eff)==(expected_mt,expected_pt,expected_eff),row
        totals[eff]+=n
    assert cursor==fpageend and selector_counts==selectors
    assert list(leaf_size_counts.values())==[int(l4),int(l2),int(l1)]
else:
    assert not raw_rows and not leaf_rows and "[mtrr] snapshot=ok" not in log
    totals[255]=fpages
candidate_sel=candidate_ty=255
if len(active_selectors)==1 and totals[0]==fpages:
    candidate_sel,candidate_ty=next(iter(active_selectors)),0
elif len(active_selectors)==1 and totals[1]==fpages:
    candidate_sel,candidate_ty=next(iter(active_selectors)),1
expected_summary=(fpages,len(leaf_rows),*(totals[x] for x in (0,1,4,5,6,255)),candidate_sel,candidate_ty,cr3,cr3)
assert tuple(int(x,0) for x in summary[0])==expected_summary
assert sum(totals.values())==fpages
assert "[mtrr] inject" not in log
assert log.index("[fbmap] coverage=ok") < log.index("[mtrr] support=") < log.index("[mtrr] framebuffer=checked") < log.index("[pmm] regions=")

# Recreate detached device words from the independently resolved candidate.
devices=re.findall(r"\[device-pte\] encode=ok start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) pages=(\d+) selector=(\d+) effective_type=(\d+) first=(0x[0-9a-f]+) last=(0x[0-9a-f]+) digest=(0x[0-9a-f]+) supervisor_rw_nx=true detached=true cr3_before=(0x[0-9a-f]+) cr3_after=(0x[0-9a-f]+) applied=false",log)
if candidate_sel==255:
    assert not devices and log.count("[device-pte] skipped=no-cache-candidate applied=false")==1
else:
    assert len(devices)==1 and candidate_ty in (0,1) and haspat=="true"
    assert "[device-pte] skipped=" not in log
    cache_flags=(0,8,16,24,128,136,144,152)[candidate_sel]
    pairs=[(va,va|(1<<63)|3|cache_flags) for va in range(fbase,fpageend,4096)]
    assert len(pairs)==fpages
    expected=(fbase,fpageend,fpages,candidate_sel,candidate_ty,pairs[0][1],pairs[-1][1],pte_digest(pairs),cr3,cr3)
    assert tuple(int(v,0) for v in devices[0])==expected
assert "[device-pte] inject" not in log
assert log.index("[mtrr] framebuffer=checked") < log.index("[device-pte] ") < log.index("[pmm] regions=")

# Reconstruct the full detached combined hierarchy, including all unused
# slots. The original image tree remains the prefix of allocated frames.
assert "[device-tree] inject" not in log
if candidate_sel==255:
    assert log.count("[device-tree] skipped=no-cache-candidate active=false")==1
    assert "[device-tree] readback=ok" not in log and "[device-tree] audit=ok" not in log
else:
    previous_used=len(prefix_to_frame)
    assert previous_used==used
    for va,w in pairs:
        for level in range(depth,1,-1):
            parent=prefix_to_frame[(level,va>>(12+9*level))]
            key=(level-1,va>>(12+9*(level-1)))
            if key not in prefix_to_frame:
                child=len(prefix_to_frame)
                assert child<64
                prefix_to_frame[key]=child
                levels[level-2]+=1
                index=(va>>(12+9*(level-1)))&511
                assert slots[parent][index]==0
                slots[parent][index]=(ab+child*4096)|3
        frame=prefix_to_frame[(1,va>>21)]
        index=(va>>12)&511
        assert slots[frame][index]==0
        slots[frame][index]=w
    n=len(prefix_to_frame)
    added=n-previous_used
    total=encoded_present+fpages
    combined_digest=pte_digest((ab+f*4096+i*8,w) for f,ts in enumerate(slots) for i,w in enumerate(ts))
    combined_present=pte_digest(sorted([(va,w) for va,w in all_leaves if w]+pairs))
    device_digest=pte_digest(pairs)
    readback=f"[device-tree] readback=ok root={ab:#x} levels={depth} tables={n} added_tables={added} links={n-1} leaves={total} image_pages={encoded_present} device_pages={fpages} unused={64-n} l1={levels[0]} l2={levels[1]} l3={levels[2]} l4={levels[3]} l5={levels[4]} selector={candidate_sel} effective_type={candidate_ty} device_digest=0x{device_digest:016x} arena_digest=0x{combined_digest:016x} active=false"
    audit=f"[device-tree] audit=ok root={ab:#x} tables={n} links={n-1} leaves={total} rx={plan_counts['rx']} ro={plan_counts['ro']} rw={plan_counts['rw']} device_pages={fpages} absent={np-encoded_present} zero_slots={64*512-(n-1)-total} present_digest=0x{combined_present:016x} device_digest=0x{device_digest:016x} arena_digest=0x{combined_digest:016x} cr3_before={cr3:#x} cr3_after={cr3:#x} exact=true active=false"
    assert log.count(readback)==log.count(audit)==1
    assert log.index("[device-pte] encode=ok") < log.index(readback) < log.index(audit) < log.index("[pmm] regions=")

# Path census: a unique physical table can have many incoming virtual
# paths. Reconstruct physical intersections and cache interpretation from
# the prior MSR snapshot, and compare the nonshared census to the earlier
# independent unique-frame inventory. Confirm the injected mirror exactly.
alias_rows=re.findall(r"\[alias\] overlap va=(0x[0-9a-f]+) pa=(0x[0-9a-f]+) size=(\d+) start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) pages=(\d+) selector=(\d+) mtrr_type=(\d+) pat_type=(\d+) effective_type=(\d+) identity=(true|false)",log)
alias_scan=re.findall(r"\[alias\] scan=ok paths=(\d+) slots=(\d+) absent=(\d+) links=(\d+) leaf4k=(\d+) leaf2m=(\d+) leaf1g=(\d+) identity_leaves=(\d+) alias_leaves=(\d+) identity_pages=(\d+) alias_pages=(\d+) selector_conflict=(\d+) effective_conflict=(\d+) unresolved=(\d+) candidate_selector=(\d+) candidate_type=(\d+) blocked=(true|false) cr3_before=(0x[0-9a-f]+) cr3_after=(0x[0-9a-f]+) active=false",log)
assert len(alias_scan)==1 and 0<len(alias_rows)<=32768
paths,aslots,aabs,alinks,a4,a2,a1,il,al,ip,ap,sc,ec,ur,csel,cty=map(int,alias_scan[0][:16])
blocked=alias_scan[0][16]=="true"
assert int(alias_scan[0][17],16)==int(alias_scan[0][18],16)==cr3
assert csel==candidate_sel and cty==candidate_ty
assert aslots==paths*512<=8*1024*1024 and alinks+1==paths
assert aslots==aabs+alinks+a4+a2+a1
assert paths>=hf and a4>=h4 and a2>=h2 and a1>=h1
ident=[]; others=[]; select_counts=[0]*8
count_sc=count_ec=count_ur=0
last_va=-1
canonical_bits=12+9*depth
for row in alias_rows:
    va,pa,sz,lo,hi,n,sel,mt,pt,eff=(int(v,0) for v in row[:-1])
    assert va>last_va and va%sz==0 and pa%sz==0 and sz in (4096,2**21,2**30)
    last_va=va
    assert va<2**(canonical_bits-1) or va>=2**64-2**(canonical_bits-1)
    assert pa+sz<=1<<width and lo==max(pa,fbase) and hi==min(pa+sz,fpageend)
    assert 0<n==(hi-lo)//4096 and 0<=sel<8
    assert (row[-1]=="true")== (va==pa)
    if hasmtrr=="true":
        boundaries={pa}|{x for s,e,t in (vars+fixed_values if fixed_on else vars) for x in (s,e) if pa<x<pa+sz}
        resolved={mtrr_at(x) for x in boundaries}
        expected_mt=255 if 255 in resolved else 254 if len(resolved)>1 else next(iter(resolved))
    else: expected_mt=255
    expected_pt=pats[sel] if haspat=="true" else 255
    expected_eff=255
    if hasmtrr=="true" and cd==nw=="false" and expected_mt in allowed and expected_pt!=255:
        if expected_pt==6: expected_eff=expected_mt
        elif expected_pt==expected_mt or (expected_mt==6 and expected_pt in (1,4,5)):expected_eff=expected_pt
    assert (mt,pt,eff)==(expected_mt,expected_pt,expected_eff)
    count_sc+=n*(candidate_sel!=255 and sel!=candidate_sel)
    count_ec+=n*(candidate_ty!=255 and eff!=255 and eff!=candidate_ty)
    count_ur+=n*(eff==255)
    if va==pa:
        ident.append((va,pa,sz,lo,hi,n,sel,mt,pt,eff))
        select_counts[sel]+=n
    else: others.append((va,pa,sz,lo,hi,n,sel,mt,pt,eff))
assert len(ident)==il and len(others)==al and sum(r[5] for r in ident)==ip==fpages
assert sum(r[5] for r in others)==ap and select_counts==selectors
assert (count_sc,count_ec,count_ur)==(sc,ec,ur)
assert blocked==(candidate_sel==255 or ap!=0 or sc!=0 or ec!=0 or ur!=0)
cursor=fbase
for r in ident:
    assert r[3]==cursor
    cursor=r[4]
assert cursor==fpageend
if hasmtrr=="true":
    expected_identity=[(int(a,16),int(a,16),int(sz),max(int(a,16),fbase),min(int(b,16),fpageend),int(n),int(sel),int(mt),int(pt),int(eff)) for a,b,sz,n,sel,mt,pt,eff in leaf_rows]
    assert ident==expected_identity
if os.getenv("VEYRA_TEST_MODE")=="cache-alias":
    root_inject=re.findall(r"\[alias\] inject root_slot=511 original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log)
    leaf_inject=re.findall(r"\[alias\] inject leaf_va=(0x[0-9a-f]+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log)
    assert len(root_inject)==len(leaf_inject)==1
    old,new=map(lambda x:int(x,16),root_inject[0])
    assert old&1==0 and new&129==1
    assert (new&0x000ffffffffff000) in ha
    inj_va,old,new=map(lambda x:int(x,16),leaf_inject[0])
    assert old&1==1 and new==old^8
    assert paths>hf and ap==ip and al==il and blocked and sc>0 and candidate_sel!=255
    mirror=2**64-2**(12+9*(depth-1))
    for row,src in zip(others,ident):
        assert row[0]==mirror|src[0] and row[1:6]==src[1:6]
        assert row[6]==(src[6]^1 if row[0]==inj_va else src[6])
    assert inj_va==others[-1][0] and sc==others[-1][5]
else:
    assert "[alias] inject" not in log
    if shared==0:
        assert (paths,aslots,aabs,alinks,a4,a2,a1)==(hf,hf*512,absent,hf-1,h4,h2,h1)
    # OVMF's normal QEMU map is identity-only throughout the device.
    assert ap==al==0
assert log.index("[device-tree] ") < log.index("[alias] overlap ") < log.index("[alias] scan=ok") < log.index("[pmm] regions=")

# Independent kernel RAM cache audit. Reuse the raw MSR-derived functions,
# not the kernel's summary, and recompute each candidate page and each
# whole inherited leaf. Count the arena as a subset, never twice.
rc=re.findall(r"\[ram-cache\] controls pat_supported=(true|false) pat0=(\d+) cd=(true|false) nw=(true|false) root=(0x[0-9a-f]+) root_pwt_pcd=0 link_pwt_pcd=0 walk_controls_ok=(true|false) bsp_only=true",log)
assert len(rc)==1
walk_ok=cd==nw=="false" and ab%4096==0
assert rc[0]==(haspat,str(pats[0] if haspat=="true" else 255),cd,nw,f"{ab:#x}",str(walk_ok).lower())
def ram_mt(start,end):
    if hasmtrr!="true":return 255
    boundaries={start}|{x for s,e,t in (vars+fixed_values if fixed_on else vars) for x in (s,e) if start<x<end}
    resolved={mtrr_at(x) for x in boundaries}
    return 255 if 255 in resolved else 254 if len(resolved)>1 else next(iter(resolved))
def ram_eff(mt,sel):
    pt=pats[sel] if haspat=="true" else 255
    if hasmtrr!="true" or cd!="false" or nw!="false" or mt not in allowed or pt==255:return 255
    if pt==6:return mt
    if pt==mt or (mt==6 and pt in (1,4,5)):return pt
    return 255
rr=re.findall(r"\[ram-cache\] overlap va=(0x[0-9a-f]+) pa=(0x[0-9a-f]+) size=(\d+) start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) pages=(\d+) selector=(\d+) mtrr_type=(\d+) pat_type=(\d+) effective_type=(\d+) identity=(true|false)",log)
rs=re.findall(r"\[ram-cache\] scan=ok paths=(\d+) slots=(\d+) absent=(\d+) links=(\d+) leaf4k=(\d+) leaf2m=(\d+) leaf1g=(\d+) identity_leaves=(\d+) alias_leaves=(\d+) identity_pages=(\d+) alias_pages=(\d+) arena_alias_pages=(\d+) selector_conflict=(\d+) effective_conflict=(\d+) unresolved=(\d+) active=false",log)
assert len(rs)==1 and 0<len(rr)<=32768
rp,rslots,rabs,rlinks,r4,r2,r1,ril,ral,rip,rap,raap,rsc,rec,rur=map(int,rs[0])
assert rslots==rp*512<=8*1024*1024 and rlinks+1==rp and rslots==rabs+rlinks+r4+r2+r1
assert rp>=hf and r4>=h4 and r2>=h2 and r1>=h1
ram_ident=[];ram_alias=[];per_page={}
sc2=ec2=ur2=arena_alias2=0
last=-1
for row in rr:
    va,pa,sz,lo,hi,n,sel,mt,pt,eff=(int(v,0) for v in row[:-1])
    assert va>last and va%sz==pa%sz==0 and sz in (4096,2**21,2**30)
    last=va
    assert va<2**(canonical_bits-1) or va>=2**64-2**(canonical_bits-1)
    assert pa+sz<=1<<width and lo==max(pa,ib) and hi==min(pa+sz,ipe)
    assert 0<n==(hi-lo)//4096 and 0<=sel<8 and (va==pa)==(row[-1]=="true")
    assert mt==ram_mt(pa,pa+sz) and pt==(pats[sel] if haspat=="true" else 255) and eff==ram_eff(mt,sel)
    sc2+=n*(sel!=0);ec2+=n*(eff not in (6,255));ur2+=n*(eff==255)
    if va==pa:
        ram_ident.append((va,pa,sz,lo,hi,n,sel,mt,pt,eff))
        for p in range(lo,hi,4096):
            assert p not in per_page
            per_page[p]=(sel,eff)
    else:
        ram_alias.append((va,pa,sz,lo,hi,n,sel,mt,pt,eff))
        arena_alias2+=max(0,min(hi,ae)-max(lo,ab))//4096
assert len(ram_ident)==ril and len(ram_alias)==ral and sum(r[5] for r in ram_ident)==rip==np
assert set(per_page)=={va for va,_ in all_leaves}
assert sum(r[5] for r in ram_alias)==rap and (sc2,ec2,ur2,arena_alias2)==(rsc,rec,rur,raap)
if os.getenv("VEYRA_TEST_MODE")=="ram-cache-alias":
    ri=re.findall(r"\[ram-cache\] inject root_slot=511 original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log)
    li=re.findall(r"\[ram-cache\] inject leaf_va=(0x[0-9a-f]+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log)
    assert len(ri)==len(li)==1
    old,new=map(lambda x:int(x,16),ri[0])
    assert old&1==0 and new&129==1 and new&0x000ffffffffff000 in ha
    inj_va,old,new=map(lambda x:int(x,16),li[0])
    assert old&1==1 and new==old^8
    assert rp>hf and rap==np and ral==ril and raap==64
    mirror=2**64-2**(12+9*(depth-1))
    for row,src in zip(ram_alias,ram_ident):
        assert row[0]==mirror|src[0] and row[1:6]==src[1:6]
        assert row[6]==(src[6]^1 if row[0]==inj_va else src[6])
    changed=[r for r in ram_alias if r[0]==inj_va]
    assert len(changed)==1 and changed[0][3]<=ae-4096<changed[0][4] and rsc>0 and rec+rur>0
else:
    assert "[ram-cache] inject" not in log and ral==rap==raap==0
    if shared==0:assert (rp,rslots,rabs,rlinks,r4,r2,r1)==(hf,hf*512,absent,hf-1,h4,h2,h1)
old_wb=old_other=old_unknown=sel_conf=target_wb=target_other=target_unknown=arena_wb=walk_wb=0
for va,w in all_leaves:
    sel,eff=per_page[va]
    old_wb+=eff==6;old_other+=eff not in (6,255);old_unknown+=eff==255;sel_conf+=sel!=0
    mt=ram_mt(va,va+4096)
    target=ram_eff(mt,0)
    if w:
        assert w&(8|16|128)==0
        target_wb+=target==6;target_other+=target not in (6,255);target_unknown+=target==255
    if ab<=va<ae:
        assert w
        arena_wb+=sel==0 and eff==6 and target==6
        walk_wb+=walk_ok and mt==6
ram_block=(old_wb!=np or sel_conf!=0 or target_wb!=encoded_present or arena_wb!=64 or walk_wb!=64 or rap!=0 or rsc!=0 or rec!=0 or rur!=0)
expected=f"[ram-cache] preflight=checked image_pages={np} present={encoded_present} gaps={np-encoded_present} inherited_wb={old_wb} inherited_other={old_other} inherited_unknown={old_unknown} identity_selector_conflict={sel_conf} target_wb={target_wb} target_other={target_other} target_unknown={target_unknown} arena_pages=64 arena_wb={arena_wb} walk_wb={walk_wb} ram_blocked={str(ram_block).lower()} framebuffer_blocked={str(blocked).lower()} cache_blocked={str(ram_block or blocked).lower()} cr3_before={cr3:#x} cr3_after={cr3:#x} active=false"
assert log.count(expected)==1
assert log.index("[alias] scan=ok") < log.index("[ram-cache] controls") < log.index("[ram-cache] overlap") < log.index("[ram-cache] scan=ok") < log.index(expected) < log.index("[pmm] regions=")
# QEMU's unmodified RAM paths are WB; the mirrored path blocks only the
# RAM gate (framebuffer gate remains independently validated).
assert old_wb==np and target_wb==encoded_present and arena_wb==walk_wb==64 and sel_conf==0
assert ram_block==(os.getenv("VEYRA_TEST_MODE")=="ram-cache-alias")

# CPU transition preflight: independent blocker calculation, per-frame global
# census totals and proposed values. Neither a plan nor a G bit proves TLB residency.
def unique(pattern):
    rows=re.findall(pattern,log)
    assert len(rows)==1,pattern
    return rows[0]
mb,d1,c1,b7,c7,xe,tw,inv=unique(r"\[transition\] caps max_basic=(0x[0-9a-f]+) edx1=(0x[0-9a-f]+) ecx1=(0x[0-9a-f]+) ebx7=(0x[0-9a-f]+) ecx7=(0x[0-9a-f]+) ext_edx=(0x[0-9a-f]+) width=(\d+) invpcid=(true|false)")
mb,d1,c1,b7,c7,xe,tw=(int(x,0) for x in (mb,d1,c1,b7,c7,xe,tw))
assert tw==width and (mb>=7 or b7==c7==0) and (inv=="true")==bool(b7&1024)
state=unique(r"\[transition\] state cr0=(0x[0-9a-f]+) cr3=(0x[0-9a-f]+) cr4=(0x[0-9a-f]+) efer=(0x[0-9a-f]+) flags=(0x[0-9a-f]+) cs=(0x[0-9a-f]+) view_cr4=(0x[0-9a-f]+) depth=(\d+) target=(0x[0-9a-f]+)")
s0,s3,s4,se,sf,scs,view,td,tr=map(lambda x:int(x,0),state)
mode=os.getenv("VEYRA_TEST_MODE")
assert (s0,s3,s4,se,td,tr)==(cr0,cr3,cr4,efer,hl,ab)
assert view==s4|(128 if mode=="transition-pge" else 1<<17 if mode=="transition-pcid" else 0)
grows=re.findall(r"\[transition\] table base=(0x[0-9a-f]+) level=(\d+) absent=(\d+) links=(\d+) leaf4k=(\d+) leaf2m=(\d+) leaf1g=(\d+) global4k=(\d+) global2m=(\d+) global1g=(\d+) ignored_link_g=(\d+)",log)
assert len(grows)==hf
gsums=[0]*9
for row,old in zip(grows,hier_rows):
    base,lev,aa,ll,l4,l2,l1,g4,g2,g1,ig=map(lambda x:int(x,0),row)
    assert base==int(old[0],16) and lev==int(old[2])
    assert aa+ll+l4+l2+l1==512 and g4<=l4 and g2<=l2 and g1<=l1 and ig<=ll
    assert (not l4 or lev==1) and (not l2 or lev==2) and (not l1 or lev==3) and (not ll or lev>1)
    for i,x in enumerate((aa,ll,l4,l2,l1,g4,g2,g1,ig)):gsums[i]+=x
gall=unique(r"\[transition\] globals tables=(\d+) slots=(\d+) absent=(\d+) links=(\d+) leaf4k=(\d+) leaf2m=(\d+) leaf1g=(\d+) global4k=(\d+) global2m=(\d+) global1g=(\d+) ignored_link_g=(\d+) global_pages=(\d+) candidate_globals=(\d+)")
gt,gs,ga,gl,g4n,g2n,g1n,gg4,gg2,gg1,gi,gp,cg=map(int,gall)
assert gt==hf and gs==hf*512 and (ga,gl,g4n,g2n,g1n)==(absent,hf-1+shared,h4,h2,h1)
assert gsums==[ga,gl,g4n,g2n,g1n,gg4,gg2,gg1,gi] and gp==gg4+512*gg2+262144*gg1 and cg==0
injs=re.findall(r"\[transition\] inject slot=(0x[0-9a-f]+) level=(\d+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log)
if mode=="transition-pge":
    assert len(injs)==1 and gg4+gg2+gg1>=1
    slot,lev,old,new=map(lambda x:int(x,0),injs[0])
    assert old&1 and new==old|256 and (lev==1 or lev in (2,3) and old&128)
    assert (slot&~4095,int(lev)) in {(int(a,16),int(l)) for a,k,l in hier_rows}
    sz=1<<(12+9*(lev-1));pa=(old&0x000ffffffffff000)&~(sz-1)
    assert pa<=ib<pa+sz
else:assert not injs
mask=(1<<8)|(1<<9)|(3<<12)|(1<<14)|(1<<17)|(1<<18)
pge=bool(view&128);pcide=bool(view&(1<<17));five=bool(view&(1<<12))
b=0
if s0&0x80000001!=0x80000001 or not view&32 or se&0x500!=0x500 or d1&0x60!=0x60 or not xe&(1<<29) or scs&3 or td!=(5 if five else 4):b|=1
if not s0&(1<<16) or not se&(1<<11) or not xe&(1<<20) or view&((1<<22)|(1<<23)|(1<<24)):b|=2
if sf&mask or not sf&2:b|=4
if pcide:b|=8
if pge and not d1&(1<<13) or pcide and not c1&(1<<17) or five and not c7&(1<<16):b|=16
am=((1<<tw)-1)&0x000ffffffffff000
if not s3&am or s3&~(am|(0xfff if pcide else 0x18)) or not pcide and s3&0x18 or not tr or tr&~am or tr==s3&am:b|=32
if ram_block or blocked or s0&((1<<29)|(1<<30)):b|=64
if cg:b|=128
actions=[] if b else ([("clear-pge",view&~128),("load-cr3",tr),("restore-pge",view)] if pge else [("load-cr3",tr)])
def tbool(v):return str(bool(v)).lower()
expected_plan=f"[transition] plan blockers={b:#x} steps={len(actions)} pge={tbool(pge)} pcide={tbool(pcide)} pcid_tag={s3&0xfff if pcide else 0} wp={tbool(s0&(1<<16))} nxe={tbool(se&(1<<11))} cache_blocked={tbool(ram_block or blocked)} bsp_only=true planned_only=true active=false"
assert log.count(expected_plan)==1
steps=re.findall(r"\[transition\] step index=(\d+) op=([a-z0-9-]+) value=(0x[0-9a-f]+)",log)
assert [(int(i),op,int(v,16)) for i,op,v in steps]==[(i,op,v) for i,(op,v) in enumerate(actions)]
if mode=="transition-pge":assert b==0 and len(actions)==3
if mode=="transition-pcid":assert b&8 and not actions
if mode in ("cache-alias","ram-cache-alias"):assert b&64 and not actions
after=unique(r"\[transition\] unchanged cr0=(0x[0-9a-f]+) cr3=(0x[0-9a-f]+) cr4=(0x[0-9a-f]+) efer=(0x[0-9a-f]+) flags=(0x[0-9a-f]+) cs=(0x[0-9a-f]+) control_mask=(0x[0-9a-f]+) active=false")
a0,a3,a4,ae,af,acs,amask=map(lambda x:int(x,16),after)
assert (a0,a3,a4,ae,acs,amask)==(s0,s3,s4,se,scs,mask) and (sf^af)&mask==0
assert log.index("[ram-cache] preflight=checked")<log.index("[transition] caps")<log.index("[transition] globals")<log.index(expected_plan)<log.index("[transition] unchanged")<log.index("[pmm] regions=")

# Actual BSP live context and IDT gates, checked against the independently
# reconstructed candidate image leaves. These are page claims, not unique pages.
live_ctx=unique(r"\[continuity\] live rip=(0x[0-9a-f]+) rsp=(0x[0-9a-f]+) stack_base=(0x[0-9a-f]+) stack_top=(0x[0-9a-f]+) headroom=(\d+) guard=canary-inherited-detached-absent gdtr=(0x[0-9a-f]+) gdt_limit=(\d+) idtr=(0x[0-9a-f]+) idt_limit=(\d+) tr=(0x[0-9a-f]+) cs=(0x[0-9a-f]+) ss=(0x[0-9a-f]+)")
rip,sp,sbase,stop,headroom,gd,gdlim,idb,idlim,task,code_seg,stack_seg=map(lambda x:int(x,0),live_ctx)
assert (sbase,stop)==objects["stack"] and sbase+4096<=sp<stop and sp%16==0
assert headroom==sp-sbase-4096 and headroom>=16384
assert (gd,gdlim,idb,idlim,task,code_seg,stack_seg)==(objects["gdt"][0],39,objects["idt"][0],4095,24,8,16)
leaf_by_va=dict(all_leaves)
def check_live_range(a,z,role):
    assert a<z
    start=a&~4095;end=(z+4095)&~4095
    flags={"rx":1,"ro":1|(1<<63),"rw":3|(1<<63)}[role]
    for v in range(start,end,4096):assert leaf_by_va[v]==v|flags,(hex(v),role)
    return (end-start)//4096
regions=re.findall(r"\[continuity\] range name=(\w+) start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) pages=(\d+) role=(rx|rw|ro) old=ok target=ok",log)
assert len(regions)==16
rnames={};claim_count=0
for name,a,z,n,role in regions:
    a,z,n=int(a,16),int(z,16),int(n)
    assert name not in rnames
    rnames[name]=(a,z,role)
    claim_count+=n
    assert n==check_live_range(a,z,role)
for name,(a,z) in objects.items():assert rnames[name]==(a+4096 if name in ("stack","recovery_stack") else a,z,"rw")
assert rnames["rip"]==(rip,rip+15,"rx")
va,vz,vrole=rnames["vector_table"]
assert vz-va==2048 and vrole=="ro"
for name in ("common","exception","report"):
    a,z,role=rnames[name];assert z-a==15 and role=="rx"
rawg=unique(r"\[continuity\] gdt words=(0x[0-9a-f]+),(0x[0-9a-f]+),(0x[0-9a-f]+),(0x[0-9a-f]+),(0x[0-9a-f]+) busy_tss=(0x[0-9a-f]+)")
g0,g1,g2,g3,g4,tssbase=map(lambda x:int(x,16),rawg)
assert tssbase==objects["tss"][0] and g0==0
assert g1&~(1<<40)==0x00af9a000000ffff and g2&~(1<<40)==0x00cf92000000ffff
assert g3==103|((tssbase&0xffffff)<<16)|(0x8b<<40)|(((tssbase>>24)&255)<<56) and g4==tssbase>>32
tssrows=re.findall(r"\[continuity\] tss_word offset=(\d+) value=(0x[0-9a-f]+)",log)
assert [int(a) for a,w in tssrows]==list(range(0,104,8))
rawt=b"".join(int(w,16).to_bytes(8,"little") for a,w in tssrows)
et=objects["emergency"][1]
assert rawt[:36]==bytes(36) and int.from_bytes(rawt[36:44],"little")==et and rawt[44:102]==bytes(58) and int.from_bytes(rawt[102:],"little")==104
assert f"[continuity] tss base={tssbase:#x} bytes=104 ist1={et:#x} emergency_base={objects['emergency'][0]:#x} iomap=104 rsp_slots=zero other_ist=zero" in log
gates=re.findall(r"\[continuity\] gate index=(\d+) lo=(0x[0-9a-f]+) hi=(0x[0-9a-f]+) target=(0x[0-9a-f]+) vector=(0x[0-9a-f]+) ist=(\d+)",log)
assert len(gates)==256
gc=0;last=0
for j,row in enumerate(gates):
    idx,low,high,tgt,vec,ist=map(lambda x:int(x,0),row)
    assert idx==j and tgt==vec and tgt>last and ist==(1 if j==8 else 0)
    last=tgt
    assert low==(vec&65535)|(8<<16)|(ist<<32)|(0x8e<<40)|((vec&0xffff0000)<<32)
    assert high==vec>>32
    gc+=check_live_range(tgt,tgt+15,"rx")
assert leaf_by_va[sbase]==0
expected_cont=f"[continuity] audit=ok ranges=16 page_claims={claim_count} gates=256 gate_page_claims={gc} guard_mapped=false guard_canary=ok inherited_root={cr3:#x} detached_root={ab:#x} cpu_blockers={b:#x} recovery=planned-only activation_blocked=true active=false"
assert log.count(expected_cont)==1
assert "[continuity] recovery pre_switch=retain-inherited post_switch=restore-inherited-root trampoline=linked-dry-run ap_quiescence=unverified guard_unmap=detached-only" in log
assert log.index("[transition] unchanged")<log.index("[continuity] live")<log.index("[continuity] range")<log.index("[continuity] gate index=255")<log.index(expected_cont)<log.index("[pmm] regions=")
assert "[continuity] inject" not in log

# Verify the actual late raw guard stack walk, including the first zero
# slot (which may be at any level) and all 63 exact usable leaf words.
gr=unique(r"\[guard\] policy base=(0x[0-9a-f]+) end=(0x[0-9a-f]+) stack_top=(0x[0-9a-f]+) usable_pages=(\d+) old_pa=(0x[0-9a-f]+) old_leaf_size=(\d+) pe=rw target=none retained=true reserved=true pmm_excluded=true exclusive=true canary=ok active=false")
gb,ge,gstop,gpages,gpa,gsize=map(lambda x:int(x,0),gr)
assert (gb,ge,gstop,gpages,gpa)==(guard_base,guard_end,guard_top,63,guard_base)
assert (gsize,) in {(row[2],) for row in ram_ident if row[3]<=gb<row[4]}
assert plan_counts["none"]==sum(by_rva.get(rva,"gap")=="gap" for rva in range(0,img_bytes,page))+2
assert all(not gb<=int(p,16)<ge for p in allocated.groups())
assert "[guard] inject" not in log
def guard_reference(va):
    frame=0
    for level in range(depth,0,-1):
        idx=(va>>(12+9*(level-1)))&511
        word=slots[frame][idx]
        addr=ab+frame*4096+idx*8
        if word==0 or level==1:return (va,level,addr,word)
        assert word&4095==3
        frame=((word&0x000ffffffffff000)-ab)//4096
        assert 0<=frame<64
rows=re.findall(r"\[guard\] raw va=(0x[0-9a-f]+) level=(\d+) slot=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log)
assert len(rows)==64
for j,row in enumerate(rows):
    actual=tuple(int(x,0) for x in row)
    va=gb+j*4096
    assert actual==guard_reference(va)
    assert actual[-1]==(0 if j==0 else va|3|1<<63)
assert log.count(f"[guard] audit=ok absent=1 usable=63 raw=true canary=ok cr3_before={cr3:#x} cr3_after={cr3:#x} active=false")==1
assert log.count(f"[guard] pmm_exclusion=ok frame={gb:#x} free=rejected counters=unchanged")==1
assert log.index("[pe] access_audit=ok")<log.index("[guard] policy")<log.index("[protection] range start=")
assert log.index("[transition] unchanged")<log.index("[guard] raw")<log.index("[guard] audit=ok")<log.index("[continuity] live")
assert log.index("[pmm] regions=")<log.index("[guard] pmm_exclusion=ok")<log.index("[pmm] allocated=2")

# Verify real linked Win64 leaf code, its explicit fixed-layout record, and
# the actual return frame/observation. No writes to CR0/CR3/CR4 or stack.
tstart,tend,tbytes,thash=map(lambda x:int(x,0),unique(r"\[trampoline\] code start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) bytes=(\d+) hash=(0x[0-9a-f]+) abi=win64"))
assert tend-tstart==tbytes and 0<tbytes<=256
def fnv64(data):
    h=0xcbf29ce484222325
    for v in data:h=((h^v)*0x100000001b3)&0xffffffffffffffff
    return h
matches=[]
# Earlier checks reuse count for framebuffer coverage; read the PE field.
section_count=struct.unpack_from("<H",efi,off+6)[0]
for i in range(section_count):
    _,v,r,raw,ptr,*_=struct.unpack_from("<8sIIIIIIHHI",efi,opt+optn+i*40)
    if r<=tstart-ib<tend-ib<=r+min(v,raw):
        matches.append(efi[ptr+tstart-ib-r:ptr+tend-ib-r])
assert len(matches)==1
# Exact opcode allow-list; includes only reads of control registers,
# stores to RDX's output, loads from RCX and the return address, and RET.
expected_code=bytes.fromhex("0f20c0488902410f20d84c8942080f20e04889421048896218488b04244889422048894a28488b0148894230488b41784889423831c04c3b41200f94c0c3")
assert matches[0] in (expected_code,expected_code.replace(bytes.fromhex("31c0"),bytes.fromhex("33c0")))
assert fnv64(matches[0])==thash
rec,obs,floor,top=map(lambda x:int(x,16),unique(r"\[trampoline\] pre record=(0x[0-9a-f]+) observation=(0x[0-9a-f]+) floor=(0x[0-9a-f]+) top=(0x[0-9a-f]+) lifetime=stack-dry-run"))
assert (floor,top)==(sbase+4096,stop)
def tr_words(label,n):
    rows=re.findall(rf"\[trampoline\] {label} index=(\d+) word=(0x[0-9a-f]+)",log)
    assert [int(i) for i,w in rows]==list(range(n))
    return [int(w,16) for i,w in rows]
record=tr_words("record",16)
assert record[:15]==[0x31504d4152544c56,1,128,s0,s3,s4,se,sf&mask,scs,tr,floor,top,tstart,tend,b]
assert record[15]==fnv64(struct.pack("<15Q",*record[:15]))
sample=tr_words("sample",8)
esp,ret=sample[3:5]
assert sample==[s0,s3,s4,esp,ret,rec,record[0],record[15]]
assert rec%16==obs%16==0 and esp%16==8
stack_spans=[(rec,rec+128),(obs,obs+64),(esp,esp+40)]
for a,z in stack_spans:assert floor+16384<=a<z<=top
for (a,z),(x,y) in zip(sorted(stack_spans),sorted(stack_spans)[1:]):assert z<=x
t_ranges=re.findall(r"\[trampoline\] range name=(\w+) start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) pages=(\d+) role=(rx|rw) old=ok target=ok",log)
wanted=[("code",tstart,tend,"rx"),("record",rec,rec+128,"rw"),("observation",obs,obs+64,"rw"),("frame",esp,esp+40,"rw"),("return",ret,ret+15,"rx")]
assert len(t_ranges)==len(wanted)
for (name,a,z,n,role),want in zip(t_ranges,wanted):
    a,z,n=int(a,16),int(z,16),int(n)
    assert (name,a,z,role)==want and n==check_live_range(a,z,role)
assert any(a<=ret-ib<ret+15-ib<=z and role=="rx" for a,z,role in roles_by_section)
t_result,t0,t3,t4,te,tf,tc,trsp,trip=map(lambda x:int(x,0),unique(r"\[trampoline\] audit=ok result=(\d+) cr0=(0x[0-9a-f]+) cr3=(0x[0-9a-f]+) cr4=(0x[0-9a-f]+) efer=(0x[0-9a-f]+) flags=(0x[0-9a-f]+) cs=(0x[0-9a-f]+) frame_rsp=(0x[0-9a-f]+) return=(0x[0-9a-f]+) record_unchanged=true guard=ok active=false"))
assert (t_result,t0,t3,t4,te,tc,trsp,trip)==(1,s0,s3,s4,se,scs,esp,ret) and tf&mask==sf&mask
assert log.index(expected_cont)<log.index("[trampoline] range name=code")<log.index("[trampoline] record index=15")<log.index("[trampoline] sample index=0")<log.index("[trampoline] range name=frame")<log.index("[trampoline] audit=ok")<log.index("[continuity] recovery")<log.index("[pmm] regions=")
assert "[trampoline] inject" not in log

# Independent topology policy reconstruction from actual MADT records and
# CPUID/APIC readbacks. Counts describe firmware inventory, not running APs.
root_rows=re.findall(r"\[cpu-topology\] root name=(XSDT|RSDT) madt=(0x[0-9a-f]+) copies=(\d+) rejected=(\d+) valid=(true|false)",log)
assert len(root_rows)==2 and len({r[1] for r in root_rows})==1
for name,addr,copies,reject,valid in root_rows:
    inventory_row=re.search(rf"\[acpi\] {name} entries=\d+ rejected=0 MADT=(0x[0-9a-f]+)",log)
    assert inventory_row and inventory_row[1]==addr and copies=="1" and reject=="0" and valid=="true"
assert log.count(f"[cpu-topology] roots checked=2 selected={int(root_rows[0][1],16):#x} valid=true")==1
raw_cpu_rows=re.findall(r"\[cpu-topology\] record kind=(\d+) uid=(\d+) id=(\d+) flags=(0x[0-9a-f]+) injected=(true|false)",log)
actual_entries=[tuple(int(x,0) for x in row[:4]) for row in raw_cpu_rows if row[4]=="false"]
injected_entries=[tuple(int(x,0) for x in row[:4]) for row in raw_cpu_rows if row[4]=="true"]
nvcpu=int(os.getenv("VCPUS","1"))
assert len(actual_entries)==nvcpu and all(f&1 for _,_,_,f in actual_entries)
assert sorted(e[2] for e in actual_entries)==sorted(map(int,re.findall(r"\[madt\] cpu apic_id=(\d+)",log)))
assert log.count(f"[cpu-topology] census records={nvcpu} complete=true valid=true")==1
if mode=="topology-possible":assert injected_entries==[(9,0x80000000,128,2)]
else:assert not injected_entries
entries80=actual_entries+injected_entries
cpu_row=unique(r"\[cpu-topology\] cpu max=(0x[0-9a-f]+) ebx1=(0x[0-9a-f]+) ecx1=(0x[0-9a-f]+) edx1=(0x[0-9a-f]+) apic_raw=(0x[0-9a-f]+) apic_read=(true|false) x2id=(\d+) x2read=(true|false) leaf=(0x[0-9a-f]+) levels=(\d+)")
mx,raw_ebx,ce,cd,ap=map(lambda x:int(x,16),cpu_row[:5])
ap_read=cpu_row[5]=="true";xid=int(cpu_row[6]);xread=cpu_row[7]=="true";tleaf=int(cpu_row[8],16);nlevels=int(cpu_row[9])
assert (mx,ce,cd)==(mb,c1,d1)
assert ap_read and "[irq] APIC=true" in log
assert f"[irq] LAPIC base={ap&0x000ffffffffff000:#x} enabled={tbool(ap&2048)} x2mode={tbool(ap&1024)} bsp={tbool(ap&256)}" in log
injects=re.findall(r"\[cpu-topology\] inject leaf1_ebx original=(0x[0-9a-f]+) view=(0x[0-9a-f]+)",log)
if mode=="topology-id":
    assert len(injects)==1 and tuple(map(lambda x:int(x,16),injects[0]))==(raw_ebx,raw_ebx^(1<<24))
    vebx=raw_ebx^(1<<24)
else:
    assert not injects
    vebx=raw_ebx
levels80=[tuple(int(x,0) for x in row) for row in re.findall(r"\[cpu-topology\] level index=(\d+) eax=(0x[0-9a-f]+) ebx=(0x[0-9a-f]+) ecx=(0x[0-9a-f]+) edx=(0x[0-9a-f]+)",log)]
assert len(levels80)==nlevels
tblock=0
logical=(vebx>>16)&255;leaf_id=vebx>>24;full=None;lmax=0;bad=False
if tleaf:
    if tleaf not in (0xb,0x1f) or mx<tleaf or not 2<=nlevels<=8:bad=True
    else:
        kinds=set();ps=pn=0
        for i,(idx,ax,bx,cx,dx) in enumerate(levels80):
            num=bx&65535;kind=(cx>>8)&255;shift=ax&31
            if idx!=i or cx&255!=i:bad=True
            if i==nlevels-1:
                if num or kind:bad=True
                continue
            if not num or not 0<kind<32 or num>1<<shift or shift<ps or num<pn or kind in kinds:bad=True
            kinds.add(kind)
            if full is None:full=dx
            elif full!=dx:bad=True
            ps,pn=shift,num;lmax=max(lmax,num)
        if not lmax:bad=True
elif nlevels:bad=True
tid=leaf_id
if full is not None:
    if full&255!=leaf_id:tblock|=8
    tid=full
if logical>1 or lmax>1 or cd&(1<<28) and logical!=1 or bad or mx<1:tblock|=32
if not (cd&512 and cd&32 and ap_read and ap&256 and ap&2048):tblock|=4
if ap&1024:
    if not ce&(1<<21) or not xread:tblock|=4
    if xread:
        if xid&255!=leaf_id or full is not None and full!=xid:tblock|=8
        tid=xid
elif xread or tid>255:tblock|=8
if not entries80 or len(entries80)>256 or len({e[1] for e in entries80})!=len(entries80) or len({e[2] for e in entries80})!=len(entries80) or any(k not in (0,9) or k==0 and (u>255 or a>=255) or k==9 and a==0xffffffff or f&~3 for k,u,a,f in entries80):tblock|=2
en=sum(bool(f&1) for _,_,_,f in entries80)
on=sum(f&3==2 for _,_,_,f in entries80)
dis=sum(f&3==0 for _,_,_,f in entries80)
bspmatch=sum(a==tid and bool(f&1) for _,_,a,f in entries80)
if bspmatch!=1:tblock|=8
if len(entries80)!=1 or en!=1 or on or dis:tblock|=16
gate80=f"[cpu-topology] gate blockers={tblock:#x} records={len(entries80)} enabled={en} online_only={on} disabled={dis} bsp_id={tid} bsp_matches={bspmatch} logical_max={logical} level_max={lmax} single_cpu_eligible={tbool(tblock==0)} cpu_plan_blockers={b:#x} ap_quiescence=unverified activation_blocked=true active=false"
assert log.count(gate80)==1,gate80
if mode=="topology-id":assert tblock&8 and nvcpu==1
elif mode=="topology-possible":assert tblock&16 and on==1 and nvcpu==1
elif nvcpu>1:assert tblock&16 and en==nvcpu
else:assert tblock==0 and bspmatch==1,gate80
assert log.index("[trampoline] audit=ok")<log.index("[cpu-topology] cpu max=")<log.index(gate80)<log.index("[continuity] recovery")<log.index("[pmm] regions=")

# Reconstruct the pointer-free MP wire region independently from loader
# receipts and guest readback. The real firmware inventory is captured
# once, before the final memory map/any ExitBootServices attempt.
def mp_phase(name):
    state,status,total,en,who,nbytes,receipt=map(lambda x:int(x,0),unique(rf"\[mp\] {name} state=(\d+) status=(0x[0-9a-f]+) total=(\d+) enabled=(\d+) who=(\d+) bytes=(\d+) checksum=(0x[0-9a-f]+)"))
    rows80=[tuple(int(x,0) for x in row) for row in re.findall(rf"\[mp\] {name} index=(\d+) id=(\d+) flags=(0x[0-9a-f]+)",log)]
    assert nbytes==3112 and [i for i,_,_ in rows80]==list(range(total))
    if state==1:
        assert status==0 and 1<=en<=total<=256 and who<total
        assert len({pid for _,pid,f in rows80})==total and all(pid<0xffffffff and f&~7==0 for _,pid,f in rows80)
        assert en==sum(bool(f&2) for _,_,f in rows80)
        assert [i for i,_,f in rows80 if f&1]==[who] and rows80[who][2]&2
    else:
        assert state in (0,2,3,4) and bool(status)==(state in (0,2)) and (total,en,who)==(0,0,65535)
    wire80=bytearray(3104)
    struct.pack_into("<8sHHIHHHHQ",wire80,0,b"VELIXMP1",1,3112,state,total,en,who,0,status)
    for i,pid,f in rows80:struct.pack_into("<QI",wire80,32+12*i,pid,f)
    v=0x811c9dc5
    for byte in wire80:v=((v^byte)*0x01000193)&0xffffffff
    assert receipt==v,(name,hex(receipt),hex(v))
    return (state,status,total,en,who,receipt,rows80)
capture81=mp_phase("capture")
publish81=mp_phase("publish")
decoded81=mp_phase("decoded")
assert publish81==decoded81
assert capture81[0]==1 and capture81[2:4]==(nvcpu,nvcpu),capture81
assert all(f&4 for _,_,f in capture81[6])
assert {pid for _,pid,_ in capture81[6]}=={e[2] for e in actual_entries}
assert capture81[6][capture81[4]][1]==(raw_ebx>>24 if not xread and full is None else xid if xread else full)
if mode=="mp-unavailable":
    assert log.count("[mp] inject unavailable original_state=1")==1
    assert publish81[:5]==(0,0x800000000000000e,0,0,65535)
elif mode=="mp-id":
    orig,viewid=map(int,unique(r"\[mp\] inject bsp_id original=(\d+) view=(\d+)"))
    assert capture81[6]==[(0,orig,7)] and publish81[6]==[(0,viewid,7)] and viewid==orig^1
    assert publish81[:5]==capture81[:5]
else:
    assert publish81==capture81
    assert "[mp] inject" not in log
assert log.index("[mp] capture state=")<log.index("[mp] publish state=")<log.index("[handoff] map_preflight=ok")<log.index("[entry] published")<log.index("[mp] decoded state=")
if mode=="retry":
    assert log.index("[mp] publish state=")<log.index("ExitBootServices attempt=1")
mstate,mstatus,mtotal,men,mwho,msum,mrows=decoded81
if mstate!=1:
    mpb,matched,mc=1,0,0
else:
    mpb=0;mc=len(entries80);matched=sum(any(pid==e[2] and bool(f&2)==bool(e[3]&1) for _,pid,f in mrows) for e in entries80)
    if mc!=mtotal or sum(bool(e[3]&1) for e in entries80)!=men:mpb|=2
    if matched!=mc or matched!=mtotal:mpb|=4
    if mrows[mwho][1]!=tid:mpb|=8
    if any(f&2 and not f&4 for _,pid,f in mrows):mpb|=16
    if (mtotal,men)!=(1,1):mpb|=32
mpgate=f"[mp] gate blockers={mpb:#x} matched={matched} madt_records={mc} firmware_eligible={tbool(mpb==0)} topology_blockers={tblock:#x} combined_single_cpu_eligible={tbool(mpb==0 and tblock==0)} ap_quiescence=unverified activation_blocked=true active=false"
assert log.count(mpgate)==1,mpgate
if mode=="mp-unavailable":assert mpb==1
elif mode=="mp-id":assert mpb==12
elif mode=="topology-possible":assert mpb&6==6
elif nvcpu>1:assert mpb==32 and matched==nvcpu
elif mode!="topology-id":assert mpb==0
assert log.index(gate80)<log.index(mpgate)<log.index("[continuity] recovery")<log.index("[pmm] regions=")


# Independently reconstruct the versioned combined gate from previously
# verified guest evidence and the full detached hierarchy census.
expected_digest82=combined_digest if candidate_sel!=255 else arena_digest
adwords82=tr_words("record",16) # previous trampoline receipt
observed82=re.findall(r"\[activation\] record index=(\d+) word=(0x[0-9a-f]+)",log)
assert [int(i) for i,w in observed82]==list(range(20))
observed82=[int(w,16) for i,w in observed82]
deferred82=0x700
blockers82=deferred82|int(b!=0)|(int(tblock!=0)<<1)|(int(mpb!=0)<<2)|(int(ram_block)<<3)|(int(blocked)<<4)
wanted82=[int.from_bytes(b"VELIXAD1","little"),1,160,t0,t3,t4,te,tf&mask,tc|(width<<16)|(depth<<24),
          tr,expected_digest82,adwords82[15],msum,b,tblock,mpb,int(ram_block)|(int(blocked)<<1),15,blockers82]
wanted82.append(fnv64(struct.pack("<19Q",*wanted82)))
assert observed82==wanted82,(observed82,wanted82)
pre82=f"[activation] pre audited_digest=0x{expected_digest82:016x} read_digest=0x{expected_digest82:016x} words=20 bytes=160 lifetime=stack-preflight"
decision82=f"[activation] decision=retain-inherited blockers={blockers82:#x} cpu={b:#x} topology={tblock:#x} mp={mpb:#x} ram_blocked={tbool(ram_block)} framebuffer_blocked={tbool(blocked)} audits=0xf deferred=0x700 root={t3:#x} target={tr:#x} arena_digest=0x{expected_digest82:016x} checksum=0x{wanted82[19]:016x} readback=ok active=false"
assert log.count(pre82)==log.count(decision82)==1,decision82
assert log.index(mpgate)<log.index(pre82)<log.index("[activation] record index=19")<log.index(decision82)<log.index("[continuity] recovery")<log.index("[pmm] regions=")
assert "[activation] inject" not in log and blockers82&0x700==0x700


# The complete recovery page is an independent registered, reserved image
# object. Reconstruct the persisted nested records and their outer receipt.
rb83,re83=objects["recovery"]
assert re83-rb83==4096 and rb83%4096==0 and ib<=rb83<re83<=ie
assert all(not (a<re83 and rb83<z) for name,(a,z) in objects.items() if name!="recovery")
assert any(a<=rb83<re83<=z for a,z in union)
assert all(not rb83<=int(p,16)<re83 for p in allocated.groups())
assert check_live_range(rb83,re83,"rw")==1
page83=unique(r"\[recovery\] page base=(0x[0-9a-f]+) end=(0x[0-9a-f]+) bytes=(\d+) old_pa=(0x[0-9a-f]+) old_leaf=(\d+) target_flags=(0x[0-9a-f]+) owner=image-static exclusive=true retained=true reserved=true pmm_excluded=true old_rw=true target_rw_nx=true active=false")
rbase,rend,rbytes,rpa,rleaf,rflags=map(lambda x:int(x,0),page83)
assert (rbase,rend,rbytes,rpa,rflags)==(rb83,re83,4096,rb83,0x8000000000000003)
assert rleaf in {row[2] for row in ram_ident if row[3]<=rb83<row[4]}
rwords83=[int.from_bytes(b"VELIXRS2","little"),2,392,rb83,1,1,16,20]+adwords82+wanted82+[rs_base,rs_floor,rs_top,rs_top-40]
assert len(rwords83)==48
rwords83.append(fnv64(struct.pack("<48Q",*rwords83)))
observed83=re.findall(r"\[recovery\] record index=(\d+) word=(0x[0-9a-f]+)",log)
assert [int(i) for i,w in observed83]==list(range(49))
assert [int(w,16) for i,w in observed83]==rwords83
marker83=int.from_bytes(b"VELIXRD2","little")
published83=f"[recovery] published base={rb83:#x} generation=1 state=prepared bytes=392 words=49 checksum=0x{rwords83[48]:016x} marker=0x{marker83:016x} padding_words=462 zero_before=true readback=ok armed=false active=false"
excluded83=f"[recovery] pmm_exclusion=ok frame={rb83:#x} free=rejected counters=unchanged"
retained83=f"[recovery] retained=ok base={rb83:#x} checksum=0x{rwords83[48]:016x} marker=0x{marker83:016x} after_pmm_heap=true root={cr3:#x} armed=false active=false"
assert log.count(published83)==log.count(excluded83)==log.count(retained83)==1
assert log.index(decision82)<log.index("[recovery] page base=")<log.index(published83)<log.index("[pmm] regions=")<log.index(excluded83)<log.index("[pmm] allocated=2")<log.index("[heap] capacity=")<log.index(retained83)<log.index("VEYRA_PART00087_READY")
assert "[recovery] inject" not in log


# Independent recovery stack verification: inherited mappings, raw detached
# words, candidate Win64 frame geometry and readback, PMM and final retention.
rs_old=re.findall(r"\[recovery-stack\] inherited va=(0x[0-9a-f]+) pa=(0x[0-9a-f]+) leaf=(\d+) rw=true",log)
assert len(rs_old)==16
for idx,row in enumerate(rs_old):
    va,pa,sz=map(lambda x:int(x,0),row)
    assert va==pa==rs_base+idx*page
    assert sz in {r[2] for r in ram_ident if r[3]<=va<r[4]}
rs_raw=re.findall(r"\[recovery-stack\] raw va=(0x[0-9a-f]+) level=(\d+) slot=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log)
assert len(rs_raw)==16
for idx,row in enumerate(rs_raw):
    va=rs_base+idx*page
    raw=tuple(int(x,0) for x in row)
    assert raw==guard_reference(va)
    assert raw[-1]==(0 if idx==0 else va|3|1<<63)
assert check_live_range(rs_floor,rs_top,"rw")==15
assert all(not rs_base<=int(p,16)<rs_top for p in allocated.groups())
rpolicy=f"[recovery-stack] policy base={rs_base:#x} floor={rs_floor:#x} top={rs_top:#x} usable=15 retained=true reserved=true exclusive=true canary=ok active=false"
raudit="[recovery-stack] audit=ok absent=1 usable=15 raw=true canary=ok active=false"
rframe=unique(r"\[recovery-stack\] frame base=(0x[0-9a-f]+) floor=(0x[0-9a-f]+) top=(0x[0-9a-f]+) entry=(0x[0-9a-f]+) bytes=40 headroom=(\d+) bsp_before=(0x[0-9a-f]+) bsp_after=(0x[0-9a-f]+) words=(0x[0-9a-f]+),(0x[0-9a-f]+),(0x[0-9a-f]+),(0x[0-9a-f]+),(0x[0-9a-f]+) scrub=ok switched=false")
rb,rf,rt,ent,room,oldsp,newsp,*words=map(lambda x:int(x,0),rframe)
assert (rb,rf,rt,ent,room)==(rs_base,rs_floor,rs_top,rs_top-40,rs_top-40-rs_floor)
assert ent%16==8 and room>=16384 and oldsp==newsp and sbase+4096<=oldsp<stop and oldsp%16==0
assert words==[0x564c585246524d31,0x1111111111111111,0x2222222222222222,0x3333333333333333,0x4444444444444444]
rexclude=f"[recovery-stack] pmm_exclusion=ok frames=16 base={rs_base:#x} free=rejected counters=unchanged"
rlate=f"[recovery-stack] retained=ok base={rs_base:#x} canary=ok usable_zero=true root={cr3:#x} active=false"
assert all(log.count(v)==1 for v in (rpolicy,raudit,rexclude,rlate))
assert log.index("[recovery-stack] inherited")<log.index(rpolicy)<log.index("[protection] plan=ok")<log.index("[recovery-stack] raw")<log.index(raudit)<log.index(expected_cont)<log.index("[recovery-stack] frame")<log.index("[trampoline] range name=code")<log.index(rexclude)<log.index("[heap] capacity=")<log.index(rlate)<log.index("VEYRA_PART00087_READY")
assert "[recovery-stack] inject" not in log

# Verify the actual bounded alternate-stack wrapper and leaf from the
# linked EFI bytes, independently of the guest's observations.
astart,aend,aleaf,aret,abytes,ahash=map(lambda x:int(x,0),unique(r"\[alternate\] code start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) leaf=(0x[0-9a-f]+) return=(0x[0-9a-f]+) bytes=(\d+) hash=(0x[0-9a-f]+) abi=win64"))
assert (aend-astart,aleaf-astart,aret-astart,abytes)==(131,86,63,131)
alt_code=[]
for i in range(section_count):
    _,v,r,raw,ptr,*_=struct.unpack_from("<8sIIIIIIHHI",efi,opt+optn+i*40)
    if r<=astart-ib<aend-ib<=r+min(v,raw):
        alt_code.append(efi[ptr+astart-ib-r:ptr+aend-ib-r])
assert len(alt_code)==1
alt_expected=bytes.fromhex("4989e24c89120f20d848894208483b416075409c5848894248a90073060075330f20e0480fbae01772294c3b817001000075204c89c44883ec20e8170000004c89d4488962300f20d848894238b801000000c331c0c348896210488b042448894218488b8180010000488942204889442408488b442408488942400f20d848894228c3")
# LLVM and GNU can choose equivalent encodings for register copies/XOR.
allowed={alt_expected}
for enc_a,enc_b in [("4989e2","4c8bd4"),("4c89c4","498be0"),("4c89d4","498be2"),("31c0","33c0")]:
    allowed|={c.replace(bytes.fromhex(enc_a),bytes.fromhex(enc_b)) for c in allowed}
assert alt_code[0] in allowed and fnv64(alt_code[0])==ahash
a_rec,a_obs,a_top,a_sum=map(lambda x:int(x,16),unique(r"\[alternate\] pre record=(0x[0-9a-f]+) observation=(0x[0-9a-f]+) top=(0x[0-9a-f]+) checksum=(0x[0-9a-f]+)"))
assert (a_rec,a_top,a_sum)==(rb83,rs_top,rwords83[48])
samples=re.findall(r"\[alternate\] sample index=(\d+) word=(0x[0-9a-f]+)",log)
assert [int(i) for i,w in samples]==list(range(10))
aw=[int(w,16) for i,w in samples]
a_old,a_pre,a_entry,a_return,a_checksum,a_leaf_cr3,a_restored,a_post,a_shadow,a_flags=aw
assert aw==[a_old,cr3,rs_top-40,aret,rwords83[48],cr3,a_old,cr3,rwords83[48],a_flags]
assert a_flags&0x67300==0 and a_flags&2 and s4&(1<<23)==0
assert a_old%16==8 and a_obs%16==0
for a,z in [(a_old,a_old+40),(a_obs,a_obs+80)]:assert sbase+4096+16384<=a<z<=stop
assert a_old+40<=a_obs or a_obs+80<=a_old
a_result,a_before,a_after,a_root=map(lambda x:int(x,0),unique(r"\[alternate\] returned result=(\d+) bsp_before=(0x[0-9a-f]+) bsp_after=(0x[0-9a-f]+) root=(0x[0-9a-f]+)"))
assert a_result==1 and a_before==a_after and a_root==cr3 and sbase+4096<=a_before<stop and a_before%16==0
aframe=unique(r"\[alternate\] frame entry=(0x[0-9a-f]+) words=(0x[0-9a-f]+),(0x[0-9a-f]+),(0x[0-9a-f]+),(0x[0-9a-f]+),(0x[0-9a-f]+) scrub=ok")
assert [int(x,16) for x in aframe]==[rs_top-40,aret,rwords83[48],0,0,0]
aranges=re.findall(r"\[alternate\] range name=(\w+) start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) pages=(\d+) role=(rx|rw) old=ok target=ok",log)
wanted_alt=[("code",astart,aend,"rx"),("record",rb83,rb83+4096,"rw"),("observation",a_obs,a_obs+80,"rw"),("frame",rs_top-40,rs_top,"rw"),("bsp_frame",a_old,a_old+40,"rw")]
assert len(aranges)==len(wanted_alt)
for (name,a,z,n,role),want in zip(aranges,wanted_alt):
    a,z,n=int(a,16),int(z,16),int(n)
    assert (name,a,z,role)==want and n==check_live_range(a,z,role)
aaudit=f"[alternate] audit=ok entry={rs_top-40:#x} return={aret:#x} original_rsp={a_old:#x} restored_rsp={a_old:#x} root={cr3:#x} checksum={rwords83[48]:#018x} guard=ok scrub=ok switched=true candidate_active=false"
assert log.count(aaudit)==1 and "[alternate] inject" not in log and "[alternate] not_switched" not in log
assert log.index(published83)<log.index("[alternate] pre")<log.index("[alternate] sample")<log.index("[alternate] returned")<log.index("[alternate] frame")<log.index(aaudit)<log.index("[continuity] recovery")<log.index("[pmm] regions=")

# Independent recovery transaction model: reconstruct the decision from
# prior evidence and actual late rechecks, then all forward/rollback steps.
hbase,hframes,hslots=map(lambda x:int(x,0),unique(r"\[switchplan\] inherited baseline=(0x[0-9a-f]+) frames=(\d+) slots=(\d+) ignored_mask=0x60"))
assert hframes==hf and hslots==hf*512
rc86=unique(r"\[switchplan\] recheck=ok inherited=(0x[0-9a-f]+) arena=(0x[0-9a-f]+) pat=(0x[0-9a-f]+) mtrr=(0x[0-9a-f]+) code=(0x[0-9a-f]+) live_cpu=(0x[0-9a-f]+) view_cpu=(0x[0-9a-f]+) topology=(0x[0-9a-f]+) mp=(0x[0-9a-f]+) globals=(\d+) guards=ok controls=unchanged active=false")
hread,arena86,pat86,mtrr86,code86,live86,view86,topo86,mp86,globals86=map(lambda x:int(x,0),rc86)
assert (hread,arena86,pat86,code86,view86,topo86,mp86,globals86)==(hbase,expected_digest82,int(cache[0][2],16),ahash,b,tblock,mpb,cg)
assert mtrr86==fnv64(b"".join(struct.pack("<QQ",int(i,16),int(v,16)) for i,v in raw_rows))
# Repeat the architectural CPU checks against actual CR4, not the test view.
actual_b=0
actual_pge=bool(s4&128);actual_pcide=bool(s4&(1<<17));actual_five=bool(s4&(1<<12))
if s0&0x80000001!=0x80000001 or not s4&32 or se&0x500!=0x500 or d1&0x60!=0x60 or not xe&(1<<29) or scs&3 or td!=(5 if actual_five else 4):actual_b|=1
if not s0&(1<<16) or not se&(1<<11) or not xe&(1<<20) or s4&((1<<22)|(1<<23)|(1<<24)):actual_b|=2
if sf&mask or not sf&2:actual_b|=4
if actual_pcide:actual_b|=8
if actual_pge and not d1&(1<<13) or actual_pcide and not c1&(1<<17) or actual_five and not c7&(1<<16):actual_b|=16
if not s3&am or s3&~(am|(0xfff if actual_pcide else 0x18)) or not actual_pcide and s3&0x18 or not tr or tr&~am or tr==s3&am:actual_b|=32
if ram_block or blocked or s0&((1<<29)|(1<<30)):actual_b|=64
if cg:actual_b|=128
assert live86==actual_b
model_allowed=(blockers82&~0x700)==0 and not actual_b
sw_blockers=blockers82|(0x1000 if actual_b else 0)|(0x2000 if view!=s4 else 0)
assert sw_blockers&0x700==0x700
forward=actions if model_allowed else []
opnum={"clear-pge":1,"load-cr3":2,"restore-pge":3}
def model_apply(state,action):
    root,cr=state;op,val=action
    assert model_allowed and root in (s3,tr) and cr&~128==view&~128
    if op=="load-cr3":
        assert not cr&(128|1<<17) and val in (s3,tr) and val!=root
        return val,cr
    if op=="clear-pge":
        assert cr==view and view&128 and val==view&~128
        return root,val
    assert op=="restore-pge" and view&128 and cr==view&~128 and val==view
    return root,val
model_trace=[len(forward),s3,view,tr]
prefix_states=[(s3,view)];forward_rows=[]
for i,action in enumerate(forward):
    root,cr=model_apply(prefix_states[-1],action)
    prefix_states.append((root,cr));op,val=action
    forward_rows.append((i,op,val,root,cr));model_trace.extend([1,i,opnum[op],val,root,cr])
assert prefix_states[-1]==((tr,view) if model_allowed else (s3,view))
prefix_rows=[];rollback_rows=[];restore_rows=[]
for prefix,(root,cr) in enumerate(prefix_states):
    rollback=[]
    if root!=s3:
        if cr&128:rollback.append(("clear-pge",view&~128));cr&=~128
        rollback.append(("load-cr3",s3))
    if cr!=view:rollback.append(("restore-pge",view))
    state=prefix_states[prefix]
    prefix_rows.append((prefix,*state,len(rollback)))
    model_trace.extend([2,prefix,len(rollback),*state])
    for i,action in enumerate(rollback):
        state=model_apply(state,action);op,val=action
        rollback_rows.append((prefix,i,op,val,*state))
        model_trace.extend([3,prefix,i,opnum[op],val,*state])
    assert state==(s3,view)
    restore_rows.append((prefix,*state))
def parse_rows(pattern):
    return [tuple(int(v,0) if v[0].isdigit() else v for v in row) for row in re.findall(pattern,log)]
assert parse_rows(r"\[switchplan\] forward index=(\d+) op=([a-z0-9-]+) value=(0x[0-9a-f]+) root=(0x[0-9a-f]+) cr4=(0x[0-9a-f]+)")==forward_rows
assert parse_rows(r"\[switchplan\] prefix index=(\d+) root=(0x[0-9a-f]+) cr4=(0x[0-9a-f]+) rollback_steps=(\d+)")==prefix_rows
assert parse_rows(r"\[switchplan\] rollback prefix=(\d+) index=(\d+) op=([a-z0-9-]+) value=(0x[0-9a-f]+) root=(0x[0-9a-f]+) cr4=(0x[0-9a-f]+)")==rollback_rows
assert parse_rows(r"\[switchplan\] restored prefix=(\d+) root=(0x[0-9a-f]+) cr4=(0x[0-9a-f]+)")==restore_rows
model_digest=fnv64(struct.pack("<"+"Q"*len(model_trace),*model_trace))
sw_words=[int.from_bytes(b"VLXSWP01","little"),1,400]+wanted82[3:9]+[tr,view,actual_b,b,wanted82[19],blockers82,rwords83[48],expected_digest82,hbase,pat86,mtrr86]+[astart,aend,aleaf,aret,ahash]+[rs_base,rs_floor,rs_top,rs_top-40]+[rb83,a_obs]+aw+[aret,rwords83[48],0,0,0]+[sw_blockers,len(forward),model_digest]
assert len(sw_words)==49
sw_words.append(fnv64(struct.pack("<49Q",*sw_words)))
sw_record=re.findall(r"\[switchplan\] record index=(\d+) word=(0x[0-9a-f]+)",log)
assert [int(i) for i,w in sw_record]==list(range(50))
assert [int(w,16) for i,w in sw_record]==sw_words
sw_decision=f"[switchplan] decision=retain-inherited blockers={sw_blockers:#x} model_allowed={tbool(model_allowed)} view_diff={tbool(view!=s4)} forward={len(forward)} prefixes={len(forward)+1} digest={model_digest:#018x} checksum={sw_words[49]:#018x} root={s3:#x} target={tr:#x} armed=false executed=false"
sw_late=f"[switchplan] retained=ok checksum={sw_words[49]:#018x} root={s3:#x} executed=false"
assert log.count(sw_decision)==log.count(sw_late)==1
assert log.index("[switchplan] inherited baseline")<log.index("[fbmap] cache")<log.index(aaudit)<log.index("[switchplan] recheck")<log.index("[switchplan] record index=49")<log.index("[switchplan] restored prefix=0")<log.index(sw_decision)<log.index("[pmm] regions=")<log.index(sw_late)<log.index("VEYRA_PART00087_READY")
assert "[switchplan] inject" not in log
# Part 87: independently validate the complete linked EFI instruction
# sequence, all offsets and branch targets, not just a guest-side hash.
ex=tuple(map(lambda x:int(x,0),unique(r"\[executor\] code start=(0x[0-9a-f]+) body=(0x[0-9a-f]+) load=(0x[0-9a-f]+) sample=(0x[0-9a-f]+) restore=(0x[0-9a-f]+) restored=(0x[0-9a-f]+) reject=(0x[0-9a-f]+) trap=(0x[0-9a-f]+) end=(0x[0-9a-f]+) bytes=(\d+) hash=(0x[0-9a-f]+) abi=win64")))
ex_start,ex_body,ex_load,ex_sample,ex_restore,ex_restored,ex_reject,ex_trap,ex_end,ex_size,ex_hash=ex
assert tuple(a-ex_start for a in ex[:9])==(0,2,60,63,67,70,90,96,98)
assert ex_size==98
ex_images=[]
for i in range(section_count):
    name,v,r,raw,ptr,*_=struct.unpack_from("<8sIIIIIIHHI",efi,opt+optn+i*40)
    if r<=ex_start-ib<ex_end-ib<=r+min(v,raw):
        assert name.rstrip(b"\0")==b".text"
        ex_images.append(efi[ptr+ex_start-ib-r:ptr+ex_end-ib-r])
assert len(ex_images)==1
machine=ex_images[0]
# Rows specify each complete instruction and its precise offset.
expected_ins=[
    (0,"eb58"),(2,"4885d2"),(5,"7453"),(7,"f7c2ff0f0000"),(13,"754b"),
    (15,"4839d1"),(18,"7446"),(20,"0f20d8"),(23,"4839c8"),(26,"753e"),
    (28,"f7c1ff0f0000"),(34,"7536"),(36,"0f20e0"),(39,"4c39c0"),
    (42,"752e"),(44,"a98000c201"),(49,"7527"),(51,"9c"),(52,"58"),
    (53,"a900730600"),(58,"751e"),(60,"0f22da"),(63,"410f20d9"),
    (67,"0f22d9"),(70,"0f20d8"),(73,"4839c8"),(76,"7512"),
    (78,"b800000000"),(83,"4939d1"),(86,"0f94c0"),(89,"c3"),
    (90,"b800000000"),(95,"c3"),(96,"0f0b")]
end_ins=0
for off,encoding in expected_ins:
    op=bytes.fromhex(encoding)
    assert off==end_ins and machine[off:off+len(op)]==op
    end_ins+=len(op)
    if op[0] in (0xeb,0x74,0x75):
        assert off+2+int.from_bytes(op[1:],"little",signed=True)==(96 if off==76 else 90)
assert end_ins==len(machine)==98 and fnv64(machine)==ex_hash
assert machine[60:70]==bytes.fromhex("0f22da410f20d90f22d9")
# Both roots cover every code page and prospective stack/record span.
ex_ranges=re.findall(r"\[executor\] range name=(\w+) start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) pages=(\d+) role=(rx|rw) old=ok target=ok",log)
wanted_ex=[("code",ex_start,ex_end,"rx"),("frame",rs_top-48,rs_top,"rw"),("stack",rs_floor,rs_top,"rw"),("record",rb83,rb83+4096,"rw")]
assert len(ex_ranges)==len(wanted_ex)
for (name,a,z,n,role),want in zip(ex_ranges,wanted_ex):
    a,z,n=int(a,16),int(z,16),int(n)
    assert (name,a,z,role)==want and n==check_live_range(a,z,role)
# The eligible shape must use the actual control view, exactly one CR3
# action, aligned distinct physical roots and no unsupported flags.
compatible=bool(s3 and tr and s3!=tr and not (s3|tr)&~am and s4==view and not s4&0x1c20080 and not sf&0x67300 and sf&2 and len(forward)==1)
ex_gate=sw_blockers|0x8000|(0 if compatible else 0x4000)
ex_audit=f"[executor] audit=ok plan={sw_words[49]:#018x} gate={ex_gate:#x} compatible={tbool(compatible)} entry=reject body=unreachable cr3_writes=2 called=false executed=false root={s3:#x} target={tr:#x}"
ex_late=f"[executor] retained=ok hash={ex_hash:#018x} gate={ex_gate:#x} root={s3:#x} called=false executed=false"
assert log.count(ex_audit)==log.count(ex_late)==1
assert log.index(sw_decision)<log.index("[executor] range name=code")<log.index(ex_audit)<log.index("[pmm] regions=")<log.index(sw_late)<log.index(ex_late)<log.index("VEYRA_PART00087_READY")
assert "[executor] inject" not in log
