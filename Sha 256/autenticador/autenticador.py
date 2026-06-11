import os

def sha256(mensagem):
    if isinstance(mensagem, str):
        mensagem = mensagem.encode('utf-8')
    
    tamanho_original_bits = len(mensagem) * 8
    
    # 1. Padding (Preenchimento)
    mensagem += b'\x80'
    while (len(mensagem) % 64) != 56:
        mensagem += b'\x00'
    
    # 2. Adicionar o tamanho (64-bit big-endian)
    mensagem += tamanho_original_bits.to_bytes(8, byteorder='big')
    
    # 3. Constantes Iniciais (H) e de Round (K)
    h0, h1, h2, h3, h4, h5, h6, h7 = (
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    )
    
    K = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]

    def rotr(x, n):
        return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

    # 4. Processamento dos Blocos
    for i in range(0, len(mensagem), 64):
        bloco = mensagem[i:i+64]
        W = [0] * 64
        for j in range(16):
            W[j] = int.from_bytes(bloco[j*4 : j*4+4], byteorder='big')
            
        for j in range(16, 64):
            # Sigmas minúsculos (σ0 e σ1)
            s0 = rotr(W[j-15], 7) ^ rotr(W[j-15], 18) ^ (W[j-15] >> 3)
            s1 = rotr(W[j-2], 17) ^ rotr(W[j-2], 19) ^ (W[j-2] >> 10)
            W[j] = (W[j-16] + s0 + W[j-7] + s1) & 0xFFFFFFFF
            
        # Inicia variáveis de trabalho com os valores do hash anterior
        a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7
        
        # 5. O Loop de Compressão (64 rounds)
        for j in range(64):
            # Sigmas maiúsculos (Σ0 e Σ1)
            S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
            ch = (e & f) ^ ((~e) & g)
            temp1 = (h + S1 + ch + K[j] + W[j]) & 0xFFFFFFFF
            
            S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & 0xFFFFFFFF
            
            h = g
            g = f
            f = e
            e = (d + temp1) & 0xFFFFFFFF
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & 0xFFFFFFFF
            
        # 6. Soma dos valores comprimidos ao hash original do bloco
        h0 = (h0 + a) & 0xFFFFFFFF
        h1 = (h1 + b) & 0xFFFFFFFF
        h2 = (h2 + c) & 0xFFFFFFFF
        h3 = (h3 + d) & 0xFFFFFFFF
        h4 = (h4 + e) & 0xFFFFFFFF
        h5 = (h5 + f) & 0xFFFFFFFF
        h6 = (h6 + g) & 0xFFFFFFFF
        h7 = (h7 + h) & 0xFFFFFFFF
        
    return '%08x%08x%08x%08x%08x%08x%08x%08x' % (h0, h1, h2, h3, h4, h5, h6, h7)

def gerar_hash_arquivo(caminho_arquivo):
    if not os.path.exists(caminho_arquivo):
        print(f"\nArquivo não encontrado: {caminho_arquivo}")
        return None
    try:
        with open(caminho_arquivo, "rb") as f:
            conteudo = f.read()
            return sha256(conteudo)
    except Exception as e:
        print(f"\nFalha ao ler arquivo: {e}")
        return None

def verificar_autenticidade(caminho_arquivo, hash_esperado):
    hash_atual = gerar_hash_arquivo(caminho_arquivo)
    if hash_atual is None:
        return False
    
    hash_esperado_limpo = hash_esperado.strip().lower()
    
    print("-" * 30)
    print(f"Hash esperado: {hash_esperado_limpo}")
    print(f"Hash atual:    {hash_atual}")
    print("-" * 30)

    if hash_atual == hash_esperado_limpo:
        print("\n O arquivo é autêntico.")
        return True
    else:
        print("\n O arquivo não é autêntico ou foi modificado.")
        return False

def menu():
    while True:
        print("\n" + "="*45)
        print("   AUTENTICADOR DE ARQUIVOS (SHA-256 CUSTOM)   ")
        print("="*45)
        print("1. Gerar hash de um arquivo")
        print("2. Verificar autenticidade de um arquivo")
        print("3. Sair")
        
        opcao = input("\nEscolha uma opção: ")
        
        if opcao == "1":
            caminho = input("Digite o caminho do arquivo: ").strip('"')
            hash_gerado = gerar_hash_arquivo(caminho)
            if hash_gerado:
                print(f"\n Hash SHA-256 gerado:\n{hash_gerado}")
                
        elif opcao == "2":
            caminho = input("Digite o caminho do arquivo: ").strip('"')
            hash_input = input("Cole o hash para verificação: ")
            verificar_autenticidade(caminho, hash_input)
            
        elif opcao == "3":
            print("Encerrando programa...")
            break
        else:
            print("Opção inválida. Tente novamente.")

if __name__ == "__main__":
    menu()