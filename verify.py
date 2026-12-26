from pathlib import Path
from PIL import Image
import re
log = Path("out/serial.log").read_text()
for message in ["[TRACE] [uefi] Entered EFI stub", "[DEBUG] [boot] BootInfo v1", "[INFO] [display] Framebuffer ready", "[INFO] [kernel] Boot test complete"]:
    assert message in log, message
assert re.search(r"\[INFO\] \[memory\] entries=\d+ free_pages=\d+", log)
assert "[ERROR]" not in log

assert "VEYRA_BOOTINFO_V1_OK" in Path("out/serial.log").read_text().splitlines()
assert "VEYRA_FRAMEBUFFER_OK" in Path("out/serial.log").read_text().splitlines()
im = Image.open("out/screen.ppm").convert("RGB")
im.save("out/screen.png")
s = min(im.width//320, im.height//200, 4)
x, y = (im.width-272*s)//2, (im.height-160*s)//2
assert s and im.getpixel((x,y)) == (87,230,191)
for top, height in [(13,21),(49,7),(104,7),(121,7),(153,7)]:
    line = im.crop((x,y+top*s,x+272*s,y+(top+height)*s))
    assert dict((rgb,n) for n,rgb in line.getcolors()).get((240,246,255),0) > 60*s*s, top

# These bounds apply to the QEMU smoke-test machine.
import os
free = int(re.search(r"free_pages=(\d+)", log)[1])
runs, largest, start = re.search(r"runs=(\d+) largest_pages=(\d+) start=(0x[0-9a-f]+)", log).groups()
assert int(runs)>0 and 0<int(largest)<=free<int(os.getenv("RAM_MIB","256"))*256
assert int(start,16)%4096 == 0
assert re.search(r"pages: reserved=\d+ loader=\d+ boot_services=\d+ runtime=\d+ acpi=\d+ mmio=\d+ unusable=\d+", log)
region = im.crop((x+135*s,y+104*s,x+272*s,y+111*s))
assert {rgb:n for n,rgb in region.getcolors()}.get((87,230,191),0) > 60*s*s

layout = re.search(r"format=(RGBX|BGRX|MASK32|MASK16) pitch_pixels=(\d+)", log)
assert layout and int(layout[2]) >= im.width
for i, color in enumerate([(255,98,106),(87,230,191),(98,159,255)]):
    cx, cy = x+(238+14*i)*s, y+24*s
    assert im.getpixel((cx, cy)) == color
    assert im.getpixel((cx+5*s, cy)) == (11,19,34)
