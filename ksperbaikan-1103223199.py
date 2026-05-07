# Project CLO 1
# Nama: Muhammad Ilham Rayanda
# NIM: 1103223199
# Kelas: TK-47-01
#aku dibantu sama github:
# https://github.com/djohansen112/py-aes
# https://github.com/faroukn/CryptoAPI
# https://github.com/liamthorell/python-aes
# https://github.com/Liquid-radium/AES-implementation-in-Python-

BLOCK_SIZE = 4  # 4 byte per blok

# AES S-Box standar (256 elemen)
AES_SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
]

INV_AES_SBOX = [0] * 256
for i, value in enumerate(AES_SBOX):
    INV_AES_SBOX[value] = i


#fungsi dasar
def text_to_ascii_bytes(text):
    try:
        return text.encode('ascii')
    except UnicodeEncodeError:
        raise ValueError("Input harus berupa karakter ASCII.")


def ascii_bytes_to_text(data):
    try:
        return data.decode('ascii')
    except UnicodeDecodeError:
        raise ValueError("Hasil dekripsi tidak valid sebagai teks ASCII.")


def bytes_to_binary_string(data):
    return ' '.join(format(b, '08b') for b in data)


def bytes_to_decimal_string(data):
    return ' '.join(str(b) for b in data)


def bytes_to_binary_bytes_string(data):
    return ' '.join(format(b, '08b') for b in data)


def binary_string_to_bytes(text):
    parts = text.strip().split()

    if not parts:
        raise ValueError("Ciphertext biner tidak boleh kosong.")

    values = []
    for part in parts:
        if len(part) != 8 or any(ch not in '01' for ch in part):
            raise ValueError("Ciphertext harus berupa byte biner 8 bit yang dipisahkan spasi.")
        values.append(int(part, 2))

    return bytes(values)


def decimal_string_to_bytes(text):
    parts = text.strip().split()

    if not parts:
        raise ValueError("Ciphertext tidak boleh kosong.")

    values = []
    for part in parts:
        if not part.isdigit():
            raise ValueError("Ciphertext harus berupa angka desimal yang dipisahkan spasi.")

        value = int(part)
        if not (0 <= value <= 255):
            raise ValueError("Setiap byte ciphertext harus bernilai 0 sampai 255.")

        values.append(value)

    return bytes(values)


def parse_key_input(user_input):
    parts = user_input.strip().split()

    if len(parts) != BLOCK_SIZE:
        raise ValueError(f"Kunci harus terdiri dari {BLOCK_SIZE} angka desimal (0-255).")

    values = []
    for part in parts:
        if not part.isdigit():
            raise ValueError("Kunci harus berupa angka desimal yang dipisahkan spasi.")

        value = int(part)
        if not (0 <= value <= 255):
            raise ValueError("Setiap byte kunci harus bernilai 0 sampai 255.")

        values.append(value)

    return bytes(values)


# Padding hanya jika memang kurang dari 1 blok penuh.
def pad_data(data):
    remainder = len(data) % BLOCK_SIZE
    if remainder == 0:
        return data

    pad_len = BLOCK_SIZE - remainder
    return data + bytes([pad_len] * pad_len)


# penyesuaian block size jika pas 4 byte
def unpad_data(data):
    if not data:
        raise ValueError("Data kosong.")

    pad_len = data[-1]

    if 1 <= pad_len <= BLOCK_SIZE and data[-pad_len:] == bytes([pad_len] * pad_len):
        return data[:-pad_len]

    return data


def split_blocks(data):
    return [data[i:i + BLOCK_SIZE] for i in range(0, len(data), BLOCK_SIZE)]


def xor_bytes(block, key):
    if len(block) != BLOCK_SIZE or len(key) != BLOCK_SIZE:
        raise ValueError("Block dan key harus 4 byte.")
    return bytes(b ^ k for b, k in zip(block, key))



# Subbytes
def subbytes_encrypt(block):
    return bytes(AES_SBOX[b] for b in block)


def subbytes_decrypt(block):
    return bytes(INV_AES_SBOX[b] for b in block)



# Shiftrows mini 2x2 
def shiftrows_encrypt(block):
    if len(block) != BLOCK_SIZE:
        raise ValueError("Ukuran blok harus 4 byte.")

    b0, b1, b2, b3 = block
 
    return bytes([b0, b1, b3, b2])


def shiftrows_decrypt(block):
    if len(block) != BLOCK_SIZE:
        raise ValueError("Ukuran blok harus 4 byte.")

    b0, b1, b3, b2 = block
    
    return bytes([b0, b1, b2, b3])



# Enkripsi dan dekripsi perblok
def encrypt_block(block, key):
    step0 = xor_bytes(block, key)
    step1 = subbytes_encrypt(step0)
    step2 = shiftrows_encrypt(step1)
    return step2


def decrypt_block(block, key):
    step1 = shiftrows_decrypt(block)
    step2 = subbytes_decrypt(step1)
    step3 = xor_bytes(step2, key)
    return step3


# MODE ECB
def ecb_encrypt(plaintext, key, show_process=False):
    data = text_to_ascii_bytes(plaintext)

    if show_process:
        print("\n[1] Plaintext:")
        print(plaintext)
        print("[2] ASCII bytes:")
        print(list(data))
        print("[3] Biner:")
        print(bytes_to_binary_string(data))
        print("[4] Kunci (desimal):")
        print(list(key))
        print("[5] Kunci (biner):")
        print(bytes_to_binary_string(key))

    padded = pad_data(data)

    if show_process:
        print("[6] Setelah padding:")
        print(list(padded))
        print(bytes_to_binary_string(padded))

    blocks = split_blocks(padded)

    if show_process:
        print("[7] Blok-blok plaintext:")
        for i, blk in enumerate(blocks, start=1):
            print(f"Blok {i}: {list(blk)} | {bytes_to_binary_string(blk)}")

    encrypted_blocks = []
    for i, blk in enumerate(blocks, start=1):
        step0 = xor_bytes(blk, key)
        step1 = subbytes_encrypt(step0)
        step2 = shiftrows_encrypt(step1)
        encrypted_blocks.append(step2)

        if show_process:
            print(f"Blok {i} setelah AddRoundKey : {list(step0)} | {bytes_to_binary_string(step0)}")
            print(f"Blok {i} setelah SubBytes    : {list(step1)} | {bytes_to_binary_string(step1)}")
            print(f"Blok {i} setelah ShiftRows   : {list(step2)} | {bytes_to_binary_string(step2)}")

    ciphertext = b''.join(encrypted_blocks)
    return bytes_to_binary_bytes_string(ciphertext)


def ecb_decrypt(ciphertext_text, key, show_process=False):
    ciphertext = binary_string_to_bytes(ciphertext_text)

    if len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("Panjang ciphertext tidak sesuai block size.")

    blocks = split_blocks(ciphertext)

    if show_process:
        print("\n[1] Blok-blok ciphertext:")
        for i, blk in enumerate(blocks, start=1):
            print(f"Blok {i}: {list(blk)} | {bytes_to_binary_string(blk)}")
        print("[2] Kunci (desimal):")
        print(list(key))
        print("[3] Kunci (biner):")
        print(bytes_to_binary_string(key))

    decrypted_blocks = []
    for i, blk in enumerate(blocks, start=1):
        step1 = shiftrows_decrypt(blk)
        step2 = subbytes_decrypt(step1)
        step3 = xor_bytes(step2, key)
        decrypted_blocks.append(step3)

        if show_process:
            print(f"Blok {i} setelah Inverse ShiftRows: {list(step1)} | {bytes_to_binary_string(step1)}")
            print(f"Blok {i} setelah Inverse SubBytes : {list(step2)} | {bytes_to_binary_string(step2)}")
            print(f"Blok {i} setelah AddRoundKey      : {list(step3)} | {bytes_to_binary_string(step3)}")

    padded_plain = b''.join(decrypted_blocks)

    if show_process:
        print("[4] Sebelum unpadding:")
        print(list(padded_plain))
        print(bytes_to_binary_string(padded_plain))

    plain = unpad_data(padded_plain)

    if show_process:
        print("[5] Setelah unpadding:")
        print(list(plain))
        print(bytes_to_binary_string(plain))

    return ascii_bytes_to_text(plain)


#Menu
def pembuka_program():

    nama = input("Nama: ").strip()
    nim = input("NIM: ").strip()

    if not nama:
        nama = "Tanpa Nama"
    if not nim:
        nim = "Tanpa NIM"

    print("\nIdentitas Pengguna:")
    print(f"Nama : {nama}")
    print(f"NIM  : {nim}")

#menu
def main():
    pembuka_program()

    while True:
        print("1. Enkripsi plaintext")
        print("2. Dekripsi ciphertext")
        print("3. Keluar")

        choice = input("Pilih menu (1/2/3): ").strip()

        if choice == '3':
            print("Program selesai.")
            break

        if choice not in ('1', '2'):
            print("Pilihan tidak valid.")
            continue

        try:
            key_input = input("Masukkan kunci 4 byte (4 angka desimal 0-255 dipisahkan spasi, contoh: 12 34 56 78): ").strip()
            key = parse_key_input(key_input)

            detail = input("Tampilkan detail proses? (y/n): ").strip().lower()
            show_process = (detail == 'y')

            if choice == '1':
                plaintext = input("Masukkan plaintext yang ingin dienkripsi: ")
                ciphertext_text = ecb_encrypt(plaintext, key, show_process)

                print("\nHasil Enkripsi ECB")
                print(f"Plaintext         : {plaintext}")
                print(f"Kunci             : {bytes_to_decimal_string(key)}")
                print(f"Ciphertext (biner): {ciphertext_text}")

            elif choice == '2':
                ciphertext_text = input("Masukkan ciphertext (byte biner 8 bit dipisahkan spasi): ").strip()
                plaintext = ecb_decrypt(ciphertext_text, key, show_process)

                print("\nHasil Dekripsi ECB")
                print(f"Ciphertext (biner): {ciphertext_text}")
                print(f"Kunci             : {bytes_to_decimal_string(key)}")
                print(f"Plaintext         : {plaintext}")

        except Exception as e:
            print(f"Terjadi error: {e}")


if __name__ == "__main__":
    main()
