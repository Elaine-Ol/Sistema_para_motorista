"use strict";
document.querySelectorAll("form[data-confirmacao]").forEach(form => {
    form.addEventListener("submit", event => {
        if (!window.confirm(form.dataset.confirmacao)) event.preventDefault();
    });
});
