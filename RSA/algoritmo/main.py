# Funções matemáticas
def exponenciacao_modular(base, expoente, modulo):
    resultado = 1
    base = base % modulo
    
    while expoente > 0:
        if (expoente % 2) == 1:
            resultado = (resultado * base) % modulo
        
        expoente = expoente // 2
        base = (base * base) % modulo
        
    return resultado

# Algoritmo de Euclides Estendido
def inverso_modular(e, phi):
    m0, x0, x1 = phi, 0, 1
    while e > 1:
        q = e // phi
        e, phi = phi, e % phi
        x0, x1 = x1 - q * x0, x0
    if x1 < 0:
        x1 += m0
    return x1

# Cifragem e Decifragem
def encrypt(public_key, plaintext):
    n, e = public_key
    # C = M^e mod n
    ciphertext = exponenciacao_modular(plaintext, e, n)
    return ciphertext

def decrypt(private_key, ciphertext):
    n, d = private_key
    # M = C^d mod n
    plaintext = exponenciacao_modular(ciphertext, d, n)
    return plaintext

# Teste com input real
if __name__ == '__main__':
    p = int(input("p: "))
    q = int(input("q: "))
    e = int(input("e: "))
    mensagem_original = int(input("Mensagem (número): "))
    
    n = p * q
    phi = (p - 1) * (q - 1)
    d = inverso_modular(e, phi)
    
    chave_publica = (n, e)
    chave_privada = (n, d)
    
    print(f"\nChave Pública (n, e): {chave_publica}")
    print(f"Chave Privada (n, d): {chave_privada}\n")
    
    mensagem_cifrada = encrypt(chave_publica, mensagem_original)
    print(f"Mensagem Cifrada: {mensagem_cifrada}")
    
    mensagem_decifrada = decrypt(chave_privada, mensagem_cifrada)
    print(f"Mensagem Decifrada: {mensagem_decifrada}")
