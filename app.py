# app.py
import binascii
import mysql.connector
import boto3
from datetime import datetime
import os

# import cipher modules
from ciphers import speck, simon, present

# ---------- CONFIG ----------
MYSQL_CONFIG = {
    'host': 'localhost',
    'user': 'root',
    'password': '',       # set your mysql root password
    'database': 'secure_iot'
}
S3_BUCKET = 'iot-encrypted-data-rgb'  # <-- change this
S3_PREFIX = 'iot_readings/'
# Example keys (change to your own secret keys)
# SPECK: two 64-bit ints (total 128-bit)
SPECK_KEY_WORDS = [0x0f0e0d0c0b0a0908, 0x0706050403020100]
# SIMON: two 64-bit ints used to produce subwords for schedule
SIMON_KEY_WORDS = [0x1918111009080100, 0x1110090801001918]
# PRESENT: 80-bit key (integer)
PRESENT_KEY80 = 0x00000000000000000000abcdef

# ---------- HELPERS ----------
def store_mysql(plaintext, ciphertext_hex, cipher_used):
    conn = mysql.connector.connect(**MYSQL_CONFIG)
    cur = conn.cursor()
    cur.execute("INSERT INTO sensor_data (plaintext, ciphertext, cipher_used) VALUES (%s,%s,%s)",
                (plaintext, ciphertext_hex, cipher_used))
    conn.commit()
    cur.close()
    conn.close()

def upload_s3(plaintext, ciphertext_hex):
    s3 = boto3.client('s3')
    timestamp = datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')
    key = f"{S3_PREFIX}{timestamp}.txt"
    body = f"{timestamp}, {plaintext}, {ciphertext_hex}\n"
    s3.put_object(Bucket=S3_BUCKET, Key=key, Body=body.encode('utf-8'))

# ---------- MAIN ----------
def main():
    print("Enter text to store (example: DIST:25 or TEMP:25):")
    user = input().strip()
    if not user:
        print("Empty input. Exiting.")
        return

    print("Choose cipher: 1) SPECK  2) SIMON  3) PRESENT")
    choice = input("Enter 1/2/3: ").strip()

    data_bytes = user.encode('utf-8')

    if choice == '1':
        # SPECK
        ct_bytes = speck.encrypt_bytes(data_bytes, SPECK_KEY_WORDS)
        cipher_name = 'SPECK'
    elif choice == '2':
        ct_bytes = simon.encrypt_bytes(data_bytes, SIMON_KEY_WORDS)
        cipher_name = 'SIMON'
    elif choice == '3':
        ct_bytes = present.encrypt_bytes(data_bytes, PRESENT_KEY80)
        cipher_name = 'PRESENT'
    else:
        print("Invalid choice.")
        return

    ct_hex = binascii.hexlify(ct_bytes).decode('ascii')

    # Print both plaintext and ciphertext
    print("\n--- OUTPUT ---")
    print("Plaintext :", user)
    print("Ciphertext (hex):", ct_hex)
    print("Cipher used:", cipher_name)

    # store in MySQL
    try:
        store_mysql(user, ct_hex, cipher_name)
        print("Stored in MySQL: OK")
    except Exception as e:
        print("MySQL store error:", e)

    # upload to S3
    try:
        upload_s3(user, ct_hex)
        print("Uploaded to S3: OK")
    except Exception as e:
        print("S3 upload error:", e)

if __name__ == "__main__":
    main()
