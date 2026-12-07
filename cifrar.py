# Cifra data.js (datos de clientes) en datos.enc.js para poder publicarlo en la web.
# La clave se lee de clave.txt (no se sube a GitHub). Uso: python cifrar.py
import base64, json, os, re, secrets
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

AQUI = os.path.dirname(os.path.abspath(__file__))
ITER = 250_000

texto = open(os.path.join(AQUI, 'data.js'), encoding='utf-8').read()
datos = json.loads(re.search(r'=\s*(\{.*\})\s*;?\s*$', texto, re.S).group(1))
ruta_logos = os.path.join(AQUI, 'logos.json')
if os.path.exists(ruta_logos): datos['logos'] = json.load(open(ruta_logos, encoding='utf-8'))
clave = open(os.path.join(AQUI, 'clave.txt'), encoding='utf-8').read().strip()

salt, iv = secrets.token_bytes(16), secrets.token_bytes(12)
key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITER).derive(clave.encode())
ct = AESGCM(key).encrypt(iv, json.dumps(datos, ensure_ascii=False).encode(), None)
b = lambda x: base64.b64encode(x).decode()
with open(os.path.join(AQUI, 'datos.enc.js'), 'w', encoding='utf-8') as f:
    f.write('window.CRM_ENC = ' + json.dumps({'iter': ITER, 'salt': b(salt), 'iv': b(iv), 'ct': b(ct)}) + ';\n')
print(f"datos.enc.js listo: {len(datos.get('leads', []))} contactos cifrados")
