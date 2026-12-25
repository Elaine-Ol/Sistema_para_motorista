CREATE DATABASE viagens CHARACTER SET utf8mb4
COLLATE utf8mb4_0900_ai_ci;

USE viagens;

-- USUARIOS
CREATE TABLE usuarios (
    id INT AUTO_INCREMENT PRIMARY KEY,
    nome VARCHAR(120) NOT NULL,
    matricula VARCHAR(30) NOT NULL UNIQUE,
    email VARCHAR(150) NOT NULL UNIQUE,
    telefone VARCHAR(20),
    senha_hash VARCHAR(255) NOT NULL,
    perfil_solicitado ENUM(
        'solicitante',
        'motorista',
        'responsavel_aprovacao',
        'outro'
    ) NOT NULL DEFAULT 'solicitante',
    especificacao_perfil VARCHAR(100),
    perfil ENUM(
        'servidor',
        'motorista',
        'responsavel_aprovacao',
        'admin'
    ) NOT NULL DEFAULT 'servidor',
    status_cadastro ENUM(
        'pendente',
        'aprovado',
        'rejeitado'
    ) NOT NULL DEFAULT 'pendente',
    ativo BOOLEAN NOT NULL DEFAULT FALSE,
    criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    atualizado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP,
    CHECK (status_cadastro = 'aprovado' OR ativo = FALSE)
) ENGINE=InnoDB;


-- VEICULOS
CREATE TABLE veiculos (
    id INT AUTO_INCREMENT PRIMARY KEY,
    identificador VARCHAR(30) NOT NULL UNIQUE,
    placa VARCHAR(8) NOT NULL UNIQUE,
    marca VARCHAR(50) NOT NULL,
    modelo VARCHAR(80) NOT NULL,
    ano SMALLINT NOT NULL,
    tipo VARCHAR(40) NOT NULL,
    situacao ENUM(
        'disponivel',
        'manutencao',
        'inativo'
    ) NOT NULL DEFAULT 'disponivel',
    criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    atualizado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;


-- MOTORISTAS
CREATE TABLE motoristas (
    id INT AUTO_INCREMENT PRIMARY KEY,
    nome VARCHAR(120) NOT NULL,
    usuario_id INT UNIQUE,
    ativo BOOLEAN NOT NULL DEFAULT TRUE,
    criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (usuario_id)
        REFERENCES usuarios(id) ON DELETE SET NULL
) ENGINE=InnoDB;


-- RESERVAS
CREATE TABLE reservas (
    id INT AUTO_INCREMENT PRIMARY KEY,
    solicitante_id INT NOT NULL,
    veiculo_id INT NOT NULL,
    motorista_id INT NOT NULL,
    data_saida DATETIME NOT NULL,
    data_retorno DATETIME NOT NULL,
    destino VARCHAR(150) NOT NULL,
    finalidade VARCHAR(500) NOT NULL,
    status ENUM(
        'pendente',
        'aprovada',
        'rejeitada',
        'cancelada'
    ) NOT NULL DEFAULT 'pendente',
    aprovador_id INT,
    analisado_em DATETIME,
    motivo_rejeicao VARCHAR(500),
    criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    atualizado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (solicitante_id) REFERENCES usuarios(id),
    FOREIGN KEY (veiculo_id) REFERENCES veiculos(id),
    FOREIGN KEY (motorista_id) REFERENCES motoristas(id),
    FOREIGN KEY (aprovador_id)
        REFERENCES usuarios(id) ON DELETE SET NULL,
    CHECK (data_retorno > data_saida),
    INDEX (veiculo_id, data_saida),
    INDEX (motorista_id, data_saida),
    INDEX (solicitante_id, data_saida),
    INDEX (status, data_saida)
) ENGINE=InnoDB;


-- MANUTENCOES
CREATE TABLE manutencoes (
    id INT AUTO_INCREMENT PRIMARY KEY,
    veiculo_id INT NOT NULL,
    tipo ENUM('preventiva','corretiva') NOT NULL,
    descricao VARCHAR(500) NOT NULL,
    data_inicio DATE NOT NULL,
    previsao_termino DATE,
    data_termino DATE,
    status ENUM(
        'pendente',
        'em_andamento',
        'concluida',
        'cancelada'
    ) NOT NULL DEFAULT 'pendente',
    registrado_por INT,
    criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    atualizado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (veiculo_id) REFERENCES veiculos(id),
    FOREIGN KEY (registrado_por)
        REFERENCES usuarios(id) ON DELETE SET NULL,
    CHECK (
        previsao_termino IS NULL
        OR previsao_termino >= data_inicio
    ),
    CHECK (
        data_termino IS NULL
        OR data_termino >= data_inicio
    ),
    INDEX (veiculo_id, status)
) ENGINE=InnoDB;


-- NOTIFICACOES
CREATE TABLE notificacoes (
    id INT AUTO_INCREMENT PRIMARY KEY,
    usuario_id INT NOT NULL,
    reserva_id INT,
    veiculo_id INT,
    mensagem VARCHAR(500) NOT NULL,
    lida BOOLEAN NOT NULL DEFAULT FALSE,
    lida_em DATETIME,
    criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id),
    FOREIGN KEY (reserva_id)
        REFERENCES reservas(id) ON DELETE SET NULL,
    FOREIGN KEY (veiculo_id)
        REFERENCES veiculos(id) ON DELETE SET NULL,
    INDEX (usuario_id, lida, criado_em)
) ENGINE=InnoDB;


-- RECUPERACAO DE SENHA
CREATE TABLE tokens_recuperacao (
    id INT AUTO_INCREMENT PRIMARY KEY,
    usuario_id INT NOT NULL,
    token_hash CHAR(64)
        CHARACTER SET ascii COLLATE ascii_bin
        NOT NULL UNIQUE,
    expira_em DATETIME NOT NULL,
    utilizado_em DATETIME,
    tentativas SMALLINT UNSIGNED DEFAULT 0,
    criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id),
    INDEX (usuario_id, expira_em)
) ENGINE=InnoDB;


-- RETIRADAS E DEVOLUCOES
CREATE TABLE movimentacoes_veiculos (
    id INT AUTO_INCREMENT PRIMARY KEY,
    reserva_id INT NOT NULL UNIQUE,
    retirada_em DATETIME,
    devolucao_em DATETIME,
    km_retirada INT UNSIGNED,
    km_devolucao INT UNSIGNED,
    observacoes VARCHAR(500),
    registrado_por INT,
    criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    atualizado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (reserva_id) REFERENCES reservas(id),
    FOREIGN KEY (registrado_por)
        REFERENCES usuarios(id) ON DELETE SET NULL,
    CHECK (
        devolucao_em IS NULL OR
        (retirada_em IS NOT NULL AND devolucao_em >= retirada_em)
    ),
    CHECK (
        km_devolucao IS NULL OR
        (km_retirada IS NOT NULL AND km_devolucao >= km_retirada)
    )
) ENGINE=InnoDB;


-- AUDITORIA
CREATE TABLE auditoria (
    id INT AUTO_INCREMENT PRIMARY KEY,
    usuario_id INT,
    acao VARCHAR(100) NOT NULL,
    ip VARCHAR(45),
    criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (usuario_id)
        REFERENCES usuarios(id) ON DELETE SET NULL
) ENGINE=InnoDB;

SHOW TABLES;
