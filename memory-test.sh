#!/bin/bash
set -eu
# Preserve the default boot evidence in the artifact.
cp out/serial.log out/256.log
cp out/screen.png out/256.png
RAM_MIB=512 ./boot.sh "$@"
mv out/serial.log out/512.log
mv out/screen.png out/512.png
mv out/256.log out/serial.log
mv out/256.png out/screen.png
python3 - <<'PY'
from pathlib import Path
import re
def free(name):
    return int(re.search(r"free_pages=(\d+)", Path("out",name).read_text())[1])
assert free("512.log") > free("serial.log")
PY
