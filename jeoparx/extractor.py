import re
from typing import List

def extract_strings(data: bytes, min_len: int = 4) -> List[str]:
    """
    Extract printable strings from binary data (latin-1 decode to preserve bytes).
    Trim leading/trailing whitespace from each extracted string so tests that
    expect exact tokens (like 'abcDEF' or 'randomtext') will pass.
    """
    pattern = rb'[\x20-\x7e]{%d,}' % min_len
    found = re.findall(pattern, data)
    # decode with latin-1 and strip leading/trailing whitespace
    return [s.decode('latin-1').strip() for s in found]
