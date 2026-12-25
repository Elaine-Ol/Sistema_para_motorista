"use strict";
const nova = document.getElementById("novaSenha");
const confirmar = document.getElementById("confirmarSenha");
function atualizarRequisitos(){
    const valor = nova.value;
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
    nova.setCustomValidity(valor && !Object.values(requisitos).every(Boolean) ? "Atenda aos requisitos de senha." : "");
    confirmar.setCustomValidity(confirmar.value && confirmar.value !== valor ? "As senhas não coincidem." : "");
}
nova.addEventListener("input", atualizarRequisitos);
confirmar.addEventListener("input", atualizarRequisitos);
document.querySelectorAll("[data-senha]").forEach(botao => {
    botao.addEventListener("click", () => {
        const campo = document.getElementById(botao.dataset.senha);
        const mostrar = campo.type === "password";
        campo.type = mostrar ? "text" : "password";
        botao.querySelector("span").textContent = mostrar ? "visibility_off" : "visibility";
        botao.setAttribute("aria-label", mostrar ? "Ocultar senha" : "Mostrar senha");
        botao.setAttribute("aria-pressed", String(mostrar));
    });
});
atualizarRequisitos();
