from pathlib import Path
import re
import sys
from PIL import Image

log = Path("out/serial.log").read_text()
assert "VEYRA_KERNEL_BOOT_OK" not in log and "VEYRA_NESTED_FAULT" not in log
if sys.argv[1] == "panic":
    assert re.search(r"KERNEL PANIC / CONTROLLED PANIC TEST / src/main\.rs:\d+:\d+", log)
    assert "VEYRA_PANIC" in log
elif sys.argv[1] == "bp":
    assert re.search(r"CPU EXCEPTION / VECTOR 3 / BREAKPOINT / SAVED RIP 0X[0-9A-F]{16}", log)
    assert "VEYRA_EXCEPTION" in log
else:
    assert re.search(r"CPU EXCEPTION / VECTOR 6 / INVALID OPCODE / SAVED RIP 0X[0-9A-F]{16}", log)
    assert "VEYRA_EXCEPTION" in log
im = Image.open("out/screen.ppm").convert("RGB")
s = min(im.width//320, im.height//200, 4)
x, y = (im.width-272*s)//2, (im.height-150*s)//2
assert s and im.getpixel((x, y)) == (255, 114, 124)
for row, color in [(30,(240,246,255)), (65,(255,114,124)), (84,(240,246,255))]:
    line = im.crop((x,y+row*s,x+272*s,y+(row+7)*s))
    assert dict((rgb,n) for n,rgb in line.getcolors()).get(color,0) > 60*s*s
im.save("out/screen.png")
