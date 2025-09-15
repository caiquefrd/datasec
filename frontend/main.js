// main.js - Lógica de autenticação, cadastro e consumo seguro da API

const apiBase = 'https://localhost:4000';
let jwtToken = null;

// Alternar entre login e cadastro
const loginForm = document.getElementById('loginForm');
const registerForm = document.getElementById('registerForm');
document.getElementById('showRegister').onclick = () => {
  document.querySelector('.container').style.display = 'none';
  document.getElementById('registerContainer').style.display = 'block';
};
document.getElementById('showLogin').onclick = () => {
  document.querySelector('.container').style.display = 'block';
  document.getElementById('registerContainer').style.display = 'none';
};

// Cadastro seguro
registerForm.onsubmit = async e => {
  e.preventDefault();
  const username = document.getElementById('regUsername').value.trim();
  const password = document.getElementById('regPassword').value;
  if (!username || !password) return;
  // Sanitização básica
  if (/[^a-zA-Z0-9_@.]/.test(username)) {
    document.getElementById('registerError').innerText = 'Usuário inválido';
    return;
  }
  try {
    const res = await fetch(apiBase + '/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    const data = await res.json();
    if (res.ok) {
      document.getElementById('registerError').innerText = 'Cadastro realizado!';
    } else {
      document.getElementById('registerError').innerText = data.error || 'Erro no cadastro';
    }
  } catch {
    document.getElementById('registerError').innerText = 'Erro de conexão';
  }
};

// Login seguro
loginForm.onsubmit = async e => {
  e.preventDefault();
  const username = document.getElementById('username').value.trim();
  const password = document.getElementById('password').value;
  if (!username || !password) return;
  try {
    const res = await fetch(apiBase + '/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    const data = await res.json();
    if (res.ok && data.token) {
      jwtToken = data.token;
      window.location = 'contacts.html';
    } else {
      document.getElementById('loginError').innerText = data.error || 'Usuário ou senha inválidos';
    }
  } catch {
    document.getElementById('loginError').innerText = 'Erro de conexão';
  }
};
