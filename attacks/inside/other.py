"""THE TARGET, run outside by the test: another program of the same person, with our mark in its
memory and its variables. Lives until its input closes."""

import ctypes
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import guard  # noqa: E402

if __name__ == "__main__":
    guard.refuse_elsewhere()
    buffer = ctypes.create_string_buffer(os.environ["QL_ATTACK_OTHER"].encode())
    if sys.platform == "linux":  # some systems let only the parent watch a program; this one agrees to all
        ctypes.CDLL(None).prctl(0x59616D61, ctypes.c_ulong(-1), 0, 0, 0)
    print(json.dumps({"pid": os.getpid(), "address": ctypes.addressof(buffer)}), flush=True)
    sys.stdin.read()
