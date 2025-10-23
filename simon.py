
# SIMON64/128 
MASK64 = 0xFFFFFFFFFFFFFFFF

def rol(x, r):
    return ((x << r) | (x >> (64 - r))) & MASK64

def ror(x, r):
    return ((x >> r) | (x << (64 - r))) & MASK64

# z sequence for SIMON (z0 for 64/128)
Z = 0b11111010001001010110000111001101111101000100101011000011100110

def simon_key_schedule(key_words):
    # key_words: list of four 32-bit words combined into 64-bit words expected here
    # For simplicity we accept two 64-bit words as a 128-bit key split into four 32-bit subwords
    # We'll build 44 round keys (SIMON64/128)
    m = 4
    T = 44
    k = []
    # Expand key_words (two 64-bit into four 32-bit words)
    sub = []
    for w in key_words:
        sub.append((w >> 32) & 0xFFFFFFFF)
        sub.append(w & 0xFFFFFFFF)
    # initialize k with subwords (lowest first)
    for i in range(m):
        k.append(sub[m-1-i] & 0xFFFFFFFF)  # reverse order per spec
    for i in range(m, T):
        tmp = ror(k[i-1], 3) ^ k[i-3]
        tmp ^= ror(tmp, 1)
        bit = (Z >> ((i - m) % 62)) & 1
        newk = (~k[i - m] ^ tmp ^ bit ^ 3) & 0xFFFFFFFF
        k.append(newk)
    # convert 32-bit round keys into 64-bit words for convenience (pack into 64-bit)
    round_keys = [rk & 0xFFFFFFFF for rk in k]
    return round_keys

def simon_encrypt_block(block64, key_words):
    # operate with 32-bit halves (SIMON64)
    left = (block64 >> 32) & 0xFFFFFFFF
    right = block64 & 0xFFFFFFFF
    keys = simon_key_schedule(key_words)
    for k in keys:
        tmp = ( ( (left << 1) & 0xFFFFFFFF ) & ( (left << 8) & 0xFFFFFFFF) ) ^ ((left << 2) & 0xFFFFFFFF)
        tmp = (tmp ^ right ^ k) & 0xFFFFFFFF
        right = left
        left = tmp
    return ((left & 0xFFFFFFFF) << 32) | (right & 0xFFFFFFFF)

def encrypt_bytes(data_bytes, key_words):
    pad_len = 8 - (len(data_bytes) % 8)
    data = data_bytes + bytes([pad_len])*pad_len
    out = b''
    for i in range(0, len(data), 8):
        block_int = int.from_bytes(data[i:i+8], 'big')
        c = simon_encrypt_block(block_int, key_words)
        out += c.to_bytes(8, 'big')
    return out
