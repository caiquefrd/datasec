require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const csrf = require('csurf');
const rateLimit = require('express-rate-limit');
const bodyParser = require('body-parser');
const { Pool } = require('pg');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const fs = require('fs');
const https = require('https');

const app = express();
const csrfProtection = csrf({ cookie: false });

// Segurança básica
app.use(helmet());
app.use(cors({ origin: 'https://localhost:5500', credentials: true }));
app.use(bodyParser.json());

// Limite de requisições
app.use(rateLimit({ windowMs: 15 * 60 * 1000, max: 100 }));

// Conexão com PostgreSQL
const pool = new Pool({
  connectionString: process.env.DATABASE_URL || 'postgres://usuario:senha@localhost:5432/datasec'
});

// Funções utilitárias para criptografia AES-256-CBC
const AES_SECRET = process.env.AES_SECRET || crypto.randomBytes(32);
const AES_IV = process.env.AES_IV || crypto.randomBytes(16);
function encryptAES(text) {
  const cipher = crypto.createCipheriv('aes-256-cbc', AES_SECRET, AES_IV);
  let encrypted = cipher.update(text, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  return encrypted;
}
function decryptAES(encrypted) {
  const decipher = crypto.createDecipheriv('aes-256-cbc', AES_SECRET, AES_IV);
  let decrypted = decipher.update(encrypted, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  return decrypted;
}


const jwt = require('jsonwebtoken');
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');

// Middleware de autenticação
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Token não fornecido' });
  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Token inválido' });
    req.user = user;
    next();
  });
}

// Cadastro de usuário
app.post('/register', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'Dados inválidos' });
    // Sanitização básica (XSS)
    const usernameSan = username.replace(/[^a-zA-Z0-9_@.]/g, '');
    // Criptografar username
    const usernameEnc = encryptAES(usernameSan);
    // Hash da senha
    const passwordHash = await bcrypt.hash(password, 10);
    await pool.query(
      'INSERT INTO users (username, password) VALUES ($1, $2)',
      [usernameEnc, passwordHash]
    );
    res.status(201).json({ message: 'Usuário cadastrado com sucesso' });
  } catch (err) {
    res.status(500).json({ error: 'Erro ao cadastrar usuário' });
  }
});

// Login de usuário
app.post('/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'Dados inválidos' });
    const usernameSan = username.replace(/[^a-zA-Z0-9_@.]/g, '');
    const usernameEnc = encryptAES(usernameSan);
    const result = await pool.query('SELECT * FROM users WHERE username = $1', [usernameEnc]);
    if (result.rows.length === 0) return res.status(401).json({ error: 'Usuário ou senha inválidos' });
    const user = result.rows[0];
    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(401).json({ error: 'Usuário ou senha inválidos' });
    // Gera token JWT
    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '2h' });
    res.json({ token });
  } catch (err) {
    res.status(500).json({ error: 'Erro no login' });
  }
});

// Cadastro de contato (protegido, criptografia híbrida)
app.post('/contacts', authenticateToken, async (req, res) => {
  try {
    const { name, phone, aes } = req.body;
    if (!name || !phone || !aes) return res.status(400).json({ error: 'Dados inválidos' });
    // Descriptografar chave AES com RSA-OAEP
    const privateKey = rsaPrivate;
    const cryptoLib = require('crypto');
    const aesKeyBuffer = cryptoLib.privateDecrypt(
      {
        key: privateKey,
        padding: cryptoLib.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha256'
      },
      Buffer.from(aes)
    );
    // Função para descriptografar com AES-CBC
    function decryptAESHybrid(enc, keyBuffer) {
      const iv = Buffer.from(enc.iv);
      const data = Buffer.from(enc.data);
      const decipher = cryptoLib.createDecipheriv('aes-256-cbc', keyBuffer, iv);
      let decrypted = decipher.update(data);
      decrypted = Buffer.concat([decrypted, decipher.final()]);
      return decrypted.toString('utf8');
    }
    // Descriptografar dados
    const nameDec = decryptAESHybrid(name, aesKeyBuffer);
    const phoneDec = decryptAESHybrid(phone, aesKeyBuffer);
    // Sanitização básica (XSS)
    const nameSan = nameDec.replace(/[^a-zA-Z0-9_ ]/g, '');
    const phoneSan = phoneDec.replace(/[^0-9+\-() ]/g, '');
    // Criptografar para armazenamento
    const nameEnc = encryptAES(nameSan);
    const phoneEnc = encryptAES(phoneSan);
    await pool.query(
      'INSERT INTO contacts (user_id, name, phone) VALUES ($1, $2, $3)',
      [req.user.id, nameEnc, phoneEnc]
    );
    res.status(201).json({ message: 'Contato cadastrado com sucesso' });
  } catch (err) {
    res.status(500).json({ error: 'Erro ao cadastrar contato' });
  }
});

// Listar contatos do usuário autenticado
app.get('/contacts', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query('SELECT id, name, phone FROM contacts WHERE user_id = $1', [req.user.id]);
    // Descriptografar dados
    const contatos = result.rows.map(c => ({
      id: c.id,
      name: decryptAES(c.name),
      phone: decryptAES(c.phone)
    }));
    res.json(contatos);
  } catch (err) {
    res.status(500).json({ error: 'Erro ao listar contatos' });
  }
});

// Proteção CSRF (exemplo para rotas sensíveis)
app.use('/contacts', csrfProtection, (err, req, res, next) => {
  if (err.code !== 'EBADCSRFTOKEN') return next(err);
  res.status(403).json({ error: 'CSRF token inválido' });
});

// Inicialização HTTPS

// Geração/carregamento de chave RSA para criptografia híbrida
const RSA_PRIVATE_PATH = './certs/rsa_private.pem';
const RSA_PUBLIC_PATH = './certs/rsa_public.pem';
const { generateKeyPairSync } = require('crypto');
let rsaPrivate, rsaPublic;
if (!fs.existsSync(RSA_PRIVATE_PATH) || !fs.existsSync(RSA_PUBLIC_PATH)) {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  fs.writeFileSync(RSA_PRIVATE_PATH, privateKey);
  fs.writeFileSync(RSA_PUBLIC_PATH, publicKey);
  rsaPrivate = privateKey;
  rsaPublic = publicKey;
} else {
  rsaPrivate = fs.readFileSync(RSA_PRIVATE_PATH, 'utf8');
  rsaPublic = fs.readFileSync(RSA_PUBLIC_PATH, 'utf8');
}

// Endpoint para fornecer chave pública RSA ao frontend
app.get('/rsa-public-key', (req, res) => {
  res.type('text/plain').send(rsaPublic);
});

const sslOptions = {
  key: fs.readFileSync('./certs/key.pem'),
  cert: fs.readFileSync('./certs/cert.pem')
};

https.createServer(sslOptions, app).listen(4000, () => {
  console.log('Servidor seguro rodando em https://localhost:4000');
});
