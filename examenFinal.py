# Examen Final - Estructura de Datos II
# Implementa un sistema que permita ingresar un mensaje, calcular su hash FNV-1
# comprimirlo usando RLE, firmar el hash con RSA, simular su envío, descomprimirlo
# y verificar la firma para asegurar la autenticidad del mensaje.

# Miguel Alfonzo Macario Velasquez - 1597421
# Universidad Rafael Landivar Quetzaltenango

import rsa

# FNV-1 32-bit hash implementacion
def fnv1_hash(message: str) -> int:
    FNV_prime = 16777619
    offset_basis = 2166136261
    hash_value = offset_basis
    for c in message:
        hash_value = (hash_value * FNV_prime) % (2**32)
        hash_value ^= ord(c)
    return hash_value

# RLE implementacion de Comprimir y Descomprimir 
def rle_compress(text: str) -> str:
    if not text:
        return ""
    compressed = []
    count = 1
    for i in range(1, len(text)):
        if text[i] == text[i-1]:
            count += 1
        else:
            compressed.append(text[i-1] + str(count))
            count = 1
    compressed.append(text[-1] + str(count))
    return "".join(compressed)

def rle_decompress(text: str) -> str:
    if not text:
        return ""
    decompressed = []
    i = 0
    while i < len(text):
        char = text[i]
        i += 1
        num = ''
        while i < len(text) and text[i].isdigit():
            num += text[i]
            i += 1
        decompressed.append(char * int(num))
    return "".join(decompressed)

# Generar claves RSA
(public_key, private_key) = rsa.newkeys(512)

message = ""
hash_value = None
compressed_msg = ""
signature = None
enviado = False
recibido = ""
firma_valida = False

# --- MENU ---
def menu():
    global message, hash_value, compressed_msg, signature, enviado, recibido, firma_valida

    while True:
        print("-----MENU-----")
        print("1. Ingresar Mensaje")
        print("2. Calcular hash FNV-1")
        print("3. Comprimir Mensaje")
        print("4. Firmar el hash con la clave privada RSA")
        print("5. Simular Envio")
        print("6. Descomprimir y verificar firma")
        print("7. Mostrar si el mensaje es autentico o alterado")
        print("8. Salir")

        opcion = input("Seleccione una opcion: ")
        
        # Ingresar mensaje
        if opcion == '1':
            message = input("Ingrese el mensaje: ")
            print("Mensaje ingresado.\n")

        # Calcular hash FNV-1
        elif opcion == '2':
            hash_value = fnv1_hash(message)
            print(f"Hash FNV-1 calculado: {hash_value}\n")

        # Comprimir el mensaje usando RLE
        elif opcion == '3':
            compressed_msg = rle_compress(message)
            print(f"Mensaje comprimido: {compressed_msg}\n")
        
        # Firmar el hash con la clave privada RSA
        elif opcion == '4':
            if hash_value is None:
                print("Primero debe calcular el hash.\n")
            else:
                signature = rsa.sign(str(hash_value).encode(), private_key, 'SHA-256')
                print("Hash firmado con clave privada.\n")

        # Simulación de envío
        elif opcion == '5':
            enviado = True
            recibido = compressed_msg
            print("Mensaje enviado.\n")

        # Descompresión y verificación de firma
        elif opcion == '6':
            if not enviado:
                print("Primero debe simular el envío.\n")
            else:
                original = rle_decompress(recibido)
                new_hash = fnv1_hash(original)
                try:
                    rsa.verify(str(new_hash).encode(), signature, public_key)
                    firma_valida = True
                except:
                    firma_valida = False
                print(f"Mensaje descomprimido: {original}")
                print("Proceso de verificación completado.\n")

        # Mostrar autenticidad del mensaje mediante la verificación de la firma
        elif opcion == '7':
            if firma_valida == True:
                print("El mensaje es AUTÉNTICO.\n")
            else:
                print("El mensaje fue ALTERADO o la firma no coincide.\n")

        elif opcion == '8':
            break
        else:
            print("Opción inválida.\n")

menu()
