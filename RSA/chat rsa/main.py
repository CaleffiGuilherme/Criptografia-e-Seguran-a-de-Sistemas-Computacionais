from flask import Flask, request, jsonify, send_from_directory
import math
import random
import os

app = Flask(__name__)

# Lógica RSA
def generate_keypair(p, q):
    n = p * q
    phi = (p - 1) * (q - 1)
    e = random.randrange(2, phi)
    while math.gcd(e, phi) != 1:
        e = random.randrange(2, phi)
    d = pow(e, -1, phi)
    return ((n, e), (n, d))

def encrypt(n, e, plaintext):
    return pow(plaintext, e, n)

def decrypt(n, d, ciphertext):
    return pow(ciphertext, d, n)

# Gerenciamento de Mensagens e Chaves
users = {} # Usuários e chaves públicas
messages = {} # Fila de mensagens por usuário

@app.route('/')
def index():
    return send_from_directory('.', 'index.html')

@app.route('/register', methods=['POST'])
def register():
    data = request.json
    username = data.get('username')
    public_key = data.get('public_key')
    if not username or not public_key:
        return jsonify({'error': 'Dados incompletos'}), 400
    
    users[username] = {'public_key': public_key}
    if username not in messages:
        messages[username] = []
    return jsonify({'status': 'registrado'})

@app.route('/users', methods=['GET'])
def get_users():
    return jsonify(users)

@app.route('/webhook/<recipient>', methods=['POST'])
def webhook_receive(recipient):
    # Recebe mensagem criptografada via WebHook
    data = request.json
    sender = data.get('from')
    content = data.get('content')

    if recipient not in messages:
        messages[recipient] = []
    
    msg_obj = {
        'from': sender,
        'content': content,
        'timestamp': random.randint(1000, 9999)
    }
    messages[recipient].append(msg_obj)
    
    print(f"WebHook: Nova mensagem para {recipient} de {sender}")
    return jsonify({'status': 'entregue'})

@app.route('/messages/<username>', methods=['GET'])
def get_messages(username):
    # Retorna e limpa fila de mensagens do usuário
    user_msgs = messages.get(username, [])
    messages[username] = []
    return jsonify(user_msgs)

# Endpoints RSA
@app.route('/encrypt', methods=['POST'])
def api_encrypt():
    data = request.json
    try:
        m = data.get('m')
        n = int(data.get('n'))
        e = int(data.get('e'))
        
        # Se m for uma string, cifra cada caractere
        if isinstance(m, str):
            c = [encrypt(n, e, ord(char)) for char in m]
            return jsonify({'c': c})
        else:
            # Caso contrário, trata como número único
            m_int = int(m)
            c = encrypt(n, e, m_int)
            return jsonify({'c': c})
    except Exception as err:
        return jsonify({'error': str(err)}), 400

@app.route('/decrypt', methods=['POST'])
def api_decrypt():
    data = request.json
    try:
        c = data.get('c')
        n = int(data.get('n'))
        d = int(data.get('d'))
        
        # Se c for uma lista, decifra cada elemento e junta em string
        if isinstance(c, list):
            m_chars = [chr(decrypt(n, d, int(val))) for val in c]
            m = "".join(m_chars)
            return jsonify({'m': m})
        else:
            # Caso contrário, trata como número único
            c_int = int(c)
            m = decrypt(n, d, c_int)
            return jsonify({'m': m})
    except Exception as err:
        return jsonify({'error': str(err)}), 400

@app.route('/generate_keys', methods=['POST'])
def api_generate_keys():
    data = request.json
    try:
        p = int(data.get('p'))
        q = int(data.get('q'))
        public_key, private_key = generate_keypair(p, q)
        return jsonify({
            'public': {'n': public_key[0], 'e': public_key[1]},
            'private': {'n': private_key[0], 'd': private_key[1]}
        })
    except Exception as err:
        return jsonify({'error': str(err)}), 400

if __name__ == '__main__':
    print("Servidor RSA rodando em http://localhost:5000")
    app.run(debug=True, port=5000)
