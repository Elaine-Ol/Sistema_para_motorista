const veiculo = document.getElementById("veiculo");

function mostrarVeiculo() {
    const dados = veiculo.selectedOptions[0].dataset;
    for (const campo of ["placa", "modelo", "tipo"]) {
        document.getElementById(campo).textContent = dados[campo] || "-";
    }
}

veiculo.addEventListener("change", mostrarVeiculo);
mostrarVeiculo();