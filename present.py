# PRESENT 
SBOX = [0xC,5,6,0xB,9,0,0xA,0xD,3,0xE,0xF,8,4,7,1,2]
PBOX = [
0,16,32,48,1,17,33,49,2,18,34,50,3,19,35,51,
4,20,36,52,5,21,37,53,6,22,38,54,7,23,39,55,
8,24,40,56,9,25,41,57,10,26,42,58,11,27,43,59,
12,28,44,60,13,29,45,61,14,30,46,62,15,31,47,63]

def sbox_layer(state):
    out = 0
    for i in range(16):
        nibble = (state >> (i*4)) & 0xF
        out |= (SBOX[nibble] & 0xF) << (i*4)
    return out

def pbox_layer(state):
    out = 0
    for i in range(64):
        bit = (state >> i) & 1
        out |= bit << PBOX[i]
    return out

def key_schedule_80(key80):
    round_keys = []
    k = key80
    for i in range(32):
        round_keys.append(k >> 16)
        
        k = ((k & (2**61 - 1)) << 19) | (k >> 61)
        
        msb = (k >> 76) & 0xF
        msb = SBOX[msb]
        k = (k & ~(0xF << 76)) | (msb << 76)
        k ^= (i+1) << 15
    return round_keys

def present_encrypt_block(plain64, key80):
    round_keys = key_schedule_80(key80)
    state = plain64
    for i in range(31):
        state ^= round_keys[i]
        state = sbox_layer(state)
        state = pbox_layer(state)
    state ^= round_keys[-1]
    return state

def encrypt_bytes(data_bytes, key80):
    pad_len = 8 - (len(data_bytes) % 8)
    data = data_bytes + bytes([pad_len])*pad_len
    out = b''
    for i in range(0, len(data), 8):
        block_int = int.from_bytes(data[i:i+8], 'big')
        c = present_encrypt_block(block_int, key80)
        out += c.to_bytes(8, 'big')
    return out
