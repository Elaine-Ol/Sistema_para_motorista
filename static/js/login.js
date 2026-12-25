"use strict";
const form = document.getElementById("formLogin");
const usuario = document.getElementById("usuario");
const senha = document.getElementById("senha");
const lembrar = document.getElementById("lembrar");
const botao = document.getElementById("botaoMostrarSenha");
const icone = document.getElementById("iconeSenha");
const mensagem = document.getElementById("mensagemErro");

// O navegador só pode lembrar o e-mail, nunca a senha ou a autorização.
try {
    if (!usuario.value) {
        const email = localStorage.getItem("emailLembrado");
        if (email) { usuario.value = email; lembrar.checked = true; }
    }
    // Remover os marcadores de autenticação usados no protótipo.
    for (const chave of ["usuarioLogado", "emailUsuario", "nomeUsuario", "perfilUsuario"]) {
        sessionStorage.removeItem(chave);
    }
} catch (_) {
    // Armazenamento indisponível não impede o login.
}
botao.addEventListener("click", () => {
    const mostrar = senha.type === "password";
    senha.type = mostrar ? "text" : "password";
    icone.textContent = mostrar ? "visibility_off" : "visibility";
    botao.setAttribute("aria-label", mostrar ? "Ocultar senha" : "Mostrar senha");
    botao.setAttribute("aria-pressed", String(mostrar));
});
form.addEventListener("submit", () => {
    usuario.value = usuario.value.trim().toLowerCase();
    try {
        if (lembrar.checked) localStorage.setItem("emailLembrado", usuario.value);
        else localStorage.removeItem("emailLembrado");
    } catch (_) { /* Não impede o envio do formulário. */ }
});
[usuario, senha].forEach(campo => campo.addEventListener("input", () => {
    mensagem.hidden = true;
}));
