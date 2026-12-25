"use strict";
const formCadastro = document.getElementById("formCadastro");
const perfil = document.getElementById("perfil");
const blocoOutro = document.getElementById("campoPerfilOutro");
const campoOutro = document.getElementById("perfilOutro");
const senha = document.getElementById("senha");
const confirmar = document.getElementById("confirmarSenha");
const mensagem = document.getElementById("mensagemCadastro");

function atualizarOutro() {
    const outro = perfil.value === "outro";
    blocoOutro.hidden = !outro;
    campoOutro.required = outro;
    campoOutro.disabled = !outro;
    if (!outro) campoOutro.value = "";
}
function atualizarSenha() {
    const valor = senha.value;
    const requisitos = {
        reqTamanho: valor.length >= 8 && valor.length <= 128,
        reqMaiuscula: /[A-Z]/.test(valor),
        reqMinuscula: /[a-z]/.test(valor),
        reqNumero: /[0-9]/.test(valor),
        reqEspecial: /[^\p{L}\p{N}\s]/u.test(valor)
    };
    for (const [id, valido] of Object.entries(requisitos)) {
        document.getElementById(id).classList.toggle("valido", valido);
    }
    senha.setCustomValidity(valor && !Object.values(requisitos).every(Boolean)
        ? "A senha não atende a todos os requisitos." : "");
    confirmar.setCustomValidity(confirmar.value && confirmar.value !== valor
        ? "As senhas não coincidem." : "");
}
perfil.addEventListener("change", atualizarOutro);
senha.addEventListener("input", atualizarSenha);
confirmar.addEventListener("input", atualizarSenha);
document.querySelectorAll("[data-senha]").forEach(botao => {
    botao.addEventListener("click", () => {
        const campo = document.getElementById(botao.dataset.senha);
        const mostrar = campo.type === "password";
        campo.type = mostrar ? "text" : "password";
        botao.querySelector("span").textContent = mostrar ? "visibility_off" : "visibility";
        botao.setAttribute("aria-pressed", String(mostrar));
        botao.setAttribute("aria-label", mostrar ? "Ocultar senha" : "Mostrar senha");
    });
});
document.getElementById("btnCancelarCadastro").addEventListener("click", () => {
    window.location.assign(document.querySelector(".destaque a").href);
});
atualizarOutro();
atualizarSenha();
