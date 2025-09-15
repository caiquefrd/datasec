// contacts.js - Consumo seguro da API de contatos
const apiBase = 'https://localhost:4000';
let jwtToken = localStorage.getItem('jwtToken');

if (!jwtToken) {
  window.location = 'index.html';
}

document.getElementById('logout').onclick = () => {
  localStorage.removeItem('jwtToken');
  window.location = 'index.html';
};

// Listar contatos
async function loadContacts() {
  try {
    const res = await fetch(apiBase + '/contacts', {
      headers: { 'Authorization': 'Bearer ' + jwtToken }
    });
    if (!res.ok) throw new Error();
    const contatos = await res.json();
    const ul = document.getElementById('contactsList');
    ul.innerHTML = '';
    contatos.forEach(c => {
      const li = document.createElement('li');
      li.textContent = `${c.name} - ${c.phone}`;
      ul.appendChild(li);
    });
  } catch {
    document.getElementById('contactError').innerText = 'Erro ao carregar contatos';
  }
}

loadContacts();

// Adicionar contato com criptografia híbrida
const contactForm = document.getElementById('contactForm');
contactForm.onsubmit = async e => {
  e.preventDefault();
  const name = document.getElementById('name').value.trim();
  const phone = document.getElementById('phone').value.trim();
  if (!name || !phone) return;
  // Sanitização básica
  if (/[^a-zA-Z0-9_ ]/.test(name) || /[^0-9+\-() ]/.test(phone)) {
    document.getElementById('contactError').innerText = 'Dados inválidos';
    return;
  }
  try {
    // Buscar chave pública RSA do backend
    const pem = await fetch(apiBase + '/rsa-public-key').then(r => r.text());
    const rsaPub = await importRSAPublicKey(pem);
    // Gerar chave AES
    const aesKey = await generateAESKey();
    // Criptografar dados com AES
    const encName = await encryptAES(name, aesKey);
    const encPhone = await encryptAES(phone, aesKey);
    // Criptografar chave AES com RSA
    const encAES = await encryptAESKeyWithRSA(aesKey, rsaPub);
    // Enviar dados criptografados
    const res = await fetch(apiBase + '/contacts', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + jwtToken
      },
      body: JSON.stringify({
        name: encName,
        phone: encPhone,
        aes: encAES
      })
    });
    if (res.ok) {
      document.getElementById('contactError').innerText = '';
      contactForm.reset();
      loadContacts();
    } else {
      const data = await res.json();
      document.getElementById('contactError').innerText = data.error || 'Erro ao adicionar contato';
    }
  } catch {
    document.getElementById('contactError').innerText = 'Erro de conexão';
  }
};
