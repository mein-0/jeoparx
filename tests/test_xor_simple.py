from jeoparx.xor_crack import repeating_key_xor_decrypt, break_repeating_key_xor

def test_vigenere_ice():
    pt = b"this is a secret message to test repeating xor"
    key = b"ICE"
    cipher = repeating_key_xor_decrypt(pt, key)  # same function does encryption/decryption
    res = break_repeating_key_xor(cipher, min_k=1, max_k=6, top=5)
    # ensure at least one candidate plaintext contains 'secret'
    assert any("secret" in preview.lower() for _,_,preview in res)
