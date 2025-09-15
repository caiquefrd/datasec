# Estrutura inicial do projeto

backend/
- API RESTful em Node.js + Express
- Integração com PostgreSQL
- Criptografia AES-256-CBC, bcrypt
- Proteção contra SQL Injection, XSS, CSRF, controle de acesso
- HTTPS com certificado local

frontend/
- HTML, CSS e JavaScript puro
- Consumo da API backend via HTTPS
- Criptografia híbrida (AES + RSA-OAEP) na comunicação

Ambiente seguro para cadastro de usuários e contatos, conforme requisitos da atividade.