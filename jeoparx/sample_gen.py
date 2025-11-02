# sample_gen.py
def vigenere_encrypt(plaintext: bytes, key: bytes) -> bytes:
    return bytes([plaintext[i] ^ key[i % len(key)] for i in range(len(plaintext))])

if __name__ == "__main__":
    pt = b"this is a secret message to test repeating xor"
    k = b"ICE"
    with open("sample_xor.bin", "wb") as f:
        f.write(vigenere_encrypt(pt, k))
    print("Wrote sample_xor.bin (vigenere with key ICE)")
