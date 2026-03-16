#Nama: Muhammad Ilham Rayanda Nim: 1103223199 TK4701
#Referensi:
#https://github.com/arifsuz/Program-Caesar-Chiper-Python/blob/main/CaesarChiper.py
#https://github.com/Kumar-laxmi/Algorithms/blob/main/Python/Cryptography/railfenceCipher.py
#Caesar Cipher
alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'

def caesar_encrypt(text, shift_key):
    encrypted_text = ""
    for char in text:
        if char.isalpha():
            position = alphabet.index(char)
            new_position = (position + shift_key) % 52
            new_char = alphabet[new_position]
            encrypted_text += new_char
        else:
            encrypted_text += char
    return encrypted_text

def caesar_decrypt(text, shift_key):
    decrypted_text = ""
    for char in text:
        if char.isalpha():
            position = alphabet.index(char)
            new_position = (position - shift_key) % 52
            new_char = alphabet[new_position]
            decrypted_text += new_char
        else:
            decrypted_text += char
    return decrypted_text

#Rail Fence
def rail_encrypt(plaintext):
    #Enkripsi: pisahkan genap dan ganjil
    rail1 = []
    rail2 = []
    for i, ch in enumerate(plaintext):
        if i % 2 == 0:
            rail1.append(ch)
        else:
            rail2.append(ch)
    return ''.join(rail1 + rail2)

def rail_decrypt(ciphertext):
    #Dekripsi gabungan kembali 2 jalur
    n = len(ciphertext)
    len1 = (n + 1) // 2  # panjang rail1 (genap)
    rail1 = list(ciphertext[:len1])
    rail2 = list(ciphertext[len1:])
    plain = []
    for i in range(n):
        if i % 2 == 0:
            plain.append(rail1.pop(0))
        else:
            plain.append(rail2.pop(0))
    return ''.join(plain)

#Menu
def main():
    print("Pilih:")
    print("1. Caesar Cipher")
    print("2. Rail Fence Cipher (2 jalur)")
    algo = input("Masukkan pilihan (1/2): ")

    print("Pilih operasi:")
    print("1. Enkripsi")
    print("2. Dekripsi")
    operasi = input("Masukkan pilihan (1/2): ")

    if operasi not in ('1', '2'):
        print("Pilihan tidak valid.")
        return

    teks = input("Masukkan teks: ")

    if algo == '1':  #Caesar
        key = int(input("Masukkan kunci angka: "))
        if operasi == '1':
            hasil = caesar_encrypt(teks, key)
            print("\nHasil Enkripsi Caesar")
            print(f"Plaintext : {teks}")
            print(f"Kunci     : {key}")
            print(f"Ciphertext: {hasil}")
        else:
            hasil = caesar_decrypt(teks, key)
            print("\nHasil Dekripsi Caesar")
            print(f"Ciphertext: {teks}")
            print(f"Kunci     : {key}")
            print(f"Plaintext : {hasil}")
    else:  #Rail Fence
    
        key = input("Masukkan kunci angka: ")
    
        if operasi == '1':
            hasil = rail_encrypt(teks)
            print("\nHasil Enkripsi Rail Fence (2 jalur)")
            print(f"Plaintext : {teks}")
            print(f"Kunci     : 2")
            print(f"Ciphertext: {hasil}")
        else:
            hasil = rail_decrypt(teks)
            print("\nHasil Dekripsi Rail Fence (2 jalur)")
            print(f"Ciphertext: {teks}")
            print(f"Kunci     : 2")
            print(f"Plaintext : {hasil}")

if __name__ == "__main__":
    main()
