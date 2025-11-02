# enc_detect.py
import base64
from typing import List, Tuple

def looks_like_base64(s: str) -> bool:
    s_clean = s.strip()
    if not s_clean:
        return False
    # crude char check + padding
    allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n\r "
    if any(c not in allowed for c in s):
        return False
    try:
        base64.b64decode(s_clean, validate=True)
        return True
    except Exception:
        return False

def try_base64_decode(s: str) -> List[str]:
    out = []
    if looks_like_base64(s):
        try:
            dec = base64.b64decode(s)
            out.append(dec.decode('latin-1', errors='replace'))
        except Exception:
            pass
    return out

def try_rot(s: str) -> List[Tuple[int, str]]:
    res = []
    for r in range(1, 26):
        out_chars = []
        for ch in s:
            o = ord(ch)
            if 32 <= o <= 126:
                out_chars.append(chr((o - 32 - r) % 95 + 32))
            else:
                out_chars.append(ch)
        res.append((r, ''.join(out_chars)))
    return res
