from jeoparx.extractor import extract_strings

def test_extract():
    data = b"abcDEF 1234 \x00\x01 randomtext"
    s = extract_strings(data, min_len=3)
    assert "abcDEF" in s or "randomtext" in s
