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
