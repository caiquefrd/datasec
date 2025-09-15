// crypto.js - Criptografia híbrida (AES + RSA-OAEP) para frontend
// Gera chave AES, criptografa dados e chave AES com RSA pública do backend

// Função para gerar chave AES aleatória
async function generateAESKey() {
  return window.crypto.subtle.generateKey(
    { name: 'AES-CBC', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

// Função para criptografar texto com AES
async function encryptAES(text, key) {
  const iv = window.crypto.getRandomValues(new Uint8Array(16));
  const encoder = new TextEncoder();
  const data = encoder.encode(text);
  const encrypted = await window.crypto.subtle.encrypt(
    { name: 'AES-CBC', iv },
    key,
    data
  );
  return { iv: Array.from(iv), data: Array.from(new Uint8Array(encrypted)) };
}

// Função para importar chave pública RSA do backend (PEM)
async function importRSAPublicKey(pem) {
  const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const der = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  return window.crypto.subtle.importKey(
    'spki',
    der.buffer,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    true,
    ['encrypt']
  );
}

// Função para criptografar chave AES com RSA pública
async function encryptAESKeyWithRSA(aesKey, rsaPublicKey) {
  const raw = await window.crypto.subtle.exportKey('raw', aesKey);
  const encrypted = await window.crypto.subtle.encrypt(
    { name: 'RSA-OAEP' },
    rsaPublicKey,
    raw
  );
  return Array.from(new Uint8Array(encrypted));
}
