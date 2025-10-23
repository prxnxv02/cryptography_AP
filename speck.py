# SPECK 64/128 
MASK64 = 0xFFFFFFFFFFFFFFFF

def ror(x, r):
    return ((x >> r) | ((x << (64 - r)) & MASK64)) & MASK64

def rol(x, r):
    return ((x << r) | (x >> (64 - r))) & MASK64

def speck_key_schedule(key_words):
    # key_words: [k0, k1] two 64-bit ints (128-bit key)
    l = [key_words[0]]
    k = [key_words[1]]
    rounds = 27
    for i in range(rounds):
        new_l = (ror(l[i], 8) + k[i]) & MASK64
        new_l ^= i
        l.append(new_l)
        new_k = rol(k[i], 3) ^ new_l
        k.append(new_k)
    return k  # len rounds+1

def speck_encrypt_block(block64, key_words):
    # block64: 64-bit integer
    # split into two 32-bit halves to keep compatible with simple approach
    x = (block64 >> 32) & 0xFFFFFFFF
    y = block64 & 0xFFFFFFFF
    # promote to 64-bit for operations
    x &= 0xFFFFFFFF
    y &= 0xFFFFFFFF
    keys = speck_key_schedule(key_words)
    for k in keys:
        x = (ror(x, 8) + y) & MASK64
        x ^= k
        y = rol(y, 3) ^ x
    return ((x & 0xFFFFFFFF) << 32) | (y & 0xFFFFFFFF)

def encrypt_bytes(data_bytes, key_words):
    # pad to 8 bytes (PKCS7-like)
    pad_len = 8 - (len(data_bytes) % 8)
    data = data_bytes + bytes([pad_len])*pad_len
    out = b''
    for i in range(0, len(data), 8):
        block = data[i:i+8]
        block_int = int.from_bytes(block, 'big')
        c = speck_encrypt_block(block_int, key_words)
        out += c.to_bytes(8, 'big')
    return out
