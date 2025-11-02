# jeoparx/xor_crack.py
from typing import List, Tuple
from itertools import product
import string

# English letter frequency for chi-squared scoring
ENGLISH_FREQ = {
    'a': 0.08167, 'b': 0.01492, 'c': 0.02782, 'd': 0.04253, 'e': 0.12702,
    'f': 0.02228, 'g': 0.02015, 'h': 0.06094, 'i': 0.06966, 'j': 0.00153,
    'k': 0.00772, 'l': 0.04025, 'm': 0.02406, 'n': 0.06749, 'o': 0.07507,
    'p': 0.01929, 'q': 0.00095, 'r': 0.05987, 's': 0.06327, 't': 0.09056,
    'u': 0.02758, 'v': 0.00978, 'w': 0.02360, 'x': 0.00150, 'y': 0.01974,
    'z': 0.00074, ' ': 0.13000
}

def chi_squared_score(text_bytes: bytes) -> float:
    """
    Compute chi-squared score for printable ascii letters and space.
    Lower score = closer to English.
    """
    text = bytes([b for b in text_bytes if 32 <= b < 127]).lower()
    if not text:
        return float('inf')
    N = len(text)
    observed = {ch: 0 for ch in ENGLISH_FREQ.keys()}
    for b in text:
        c = chr(b)
        if c in observed:
            observed[c] += 1
        elif c == ' ':
            observed[' '] += 1
    chi = 0.0
    for ch, exp_freq in ENGLISH_FREQ.items():
        obs = observed.get(ch, 0)
        expected = exp_freq * N
        if expected > 0:
            chi += ((obs - expected) ** 2) / expected
    return chi

def single_byte_xor_crack(cipher: bytes, top: int = 5) -> List[Tuple[int, bytes, float]]:
    """
    Try all single-byte keys; return top candidates sorted by chi-squared score.
    Each candidate: (key_byte, decrypted_bytes, score)
    """
    candidates: List[Tuple[int, bytes, float]] = []
    for k in range(256):
        dec = bytes([b ^ k for b in cipher])
        sc = chi_squared_score(dec)
        candidates.append((k, dec, sc))
    candidates.sort(key=lambda x: x[2])
    return candidates[:top]

def repeating_key_xor_decrypt(cipher: bytes, key: bytes) -> bytes:
    """Decrypt (or encrypt) repeating-key XOR."""
    if not key:
        return cipher
    return bytes([cipher[i] ^ key[i % len(key)] for i in range(len(cipher))])

def brute_force_small_keys(cipher: bytes, max_keylen: int = 3, charset: str = string.ascii_letters) -> List[Tuple[bytes, float, str]]:
    """
    Brute-force keys with limited charset up to max_keylen.
    Returns list of (key, score, plaintext) sorted by score ascending.
    Keeps memory bounded by trimming intermediate candidates.
    """
    candidates: List[Tuple[bytes, float, str]] = []
    for L in range(1, max_keylen + 1):
        # iterate combinations (careful with charset size and L)
        for tpl in product(charset, repeat=L):
            k = ''.join(tpl).encode('latin-1')
            p = repeating_key_xor_decrypt(cipher, k)
            txt = p.decode('latin-1', errors='replace')
            sc = chi_squared_score(p)
            candidates.append((k, sc, txt))
        # keep best N to limit memory
        candidates.sort(key=lambda x: x[1])
        candidates = candidates[:500]
        if candidates:
            break
    candidates.sort(key=lambda x: x[1])
    return candidates

def break_repeating_key_xor(cipher: bytes, min_k: int = 1, max_k: int = 6, top: int = 5) -> List[Tuple[bytes, float, str]]:
    """
    Try to break repeating-key XOR:
      1) heuristic: transpose + single-byte cracking per column
      2) if no plausible result: brute-force small keys (A-Z first, then ascii_letters)
    """
    results: List[Tuple[bytes, float, str]] = []

    # Heuristic per-keysize attempt
    for keysize in range(min_k, min(max_k, len(cipher)) + 1):
        # build columns
        cols = [bytes([cipher[i] for i in range(j, len(cipher), keysize)]) for j in range(keysize)]
        key_bytes: List[int] = []
        total_score = 0.0
        valid = True
        for col in cols:
            s = single_byte_xor_crack(col, top=3)
            if not s:
                valid = False
                break
            kb, decb, sc = s[0]
            key_bytes.append(kb)
            total_score += sc
        if not valid or not key_bytes:
            continue
        key = bytes(key_bytes)
        plain = repeating_key_xor_decrypt(cipher, key)
        results.append((key, total_score, plain.decode('latin-1', errors='replace')))

    # sort heuristic results by score
    results.sort(key=lambda x: x[1])

    # plausible check
    def plausible(s: str) -> bool:
        low = s.lower()
        return any(w in low for w in ("secret", "flag", "the", "ctf", "message", "password"))

    good = [r for r in results if plausible(r[2])]
    if good:
        return good[:top]

    # Fallback 1: prioritize uppercase charset (A-Z) — many CTF keys are uppercase words
    charset = string.ascii_uppercase
    for keylen in range(1, 4):
        for tpl in product(charset, repeat=keylen):
            k = "".join(tpl).encode('latin-1')
            txt = repeating_key_xor_decrypt(cipher, k).decode('latin-1', errors='replace')
            if "secret" in txt.lower() or "flag" in txt.lower():
                return [(k, 0.0, txt)]

    # Fallback 2: broader ascii_letters
    fb = brute_force_small_keys(cipher, max_keylen=3, charset=string.ascii_letters)
    if fb:
        # return top matches (with their scores)
        return fb[:top]

    # Nothing found: return heuristic results (maybe empty)
    return results[:top]
