"""Utilitario LOCAL de instalacao: cria o primeiro administrador, sem senha padrao."""
import getpass
import os
import re
import sys
import warnings
from pathlib import Path

from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

RAIZ = Path(__file__).resolve().parent
load_dotenv(RAIZ / ".env", interpolate=False)

from db import transacao


def senha_forte(senha):
    return (
        8 <= len(senha) <= 128
        and re.search(r"[A-Z]", senha)
        and re.search(r"[a-z]", senha)
        and re.search(r"[0-9]", senha)
        and any(not c.isalnum() and not c.isspace() for c in senha)
    )


def main():
    if not sys.stdin.isatty():
        raise SystemExit("Execute em um terminal interativo, na raiz do projeto.")
    if not (RAIZ / ".env").is_file():
        raise SystemExit("Configure o arquivo .env antes de continuar.")
    if any(not os.getenv(k) for k in ("DB_HOST", "DB_USER", "DB_PASSWORD", "DB_NAME", "SECRET_KEY")):
        raise SystemExit("Preencha as variaveis obrigatorias no arquivo .env.")
    if os.getenv("DB_USER", "").lower() == "root":
        raise SystemExit("Configure a conta restrita da aplicacao em vez do root.")
    # Nao criar uma segunda conta administrativa em uma instalacao existente.
    with transacao() as cursor:
        cursor.execute("SELECT id FROM usuarios WHERE perfil='admin' LIMIT 1")
        if cursor.fetchone():
            print("Ja existe administrador. Nenhuma conta foi criada.")
            return

    nome = input("Nome completo: ").strip()
    matricula = input("Matricula: ").strip()
    email = input("E-mail institucional autorizado: ").strip().lower()
    if not 1 <= len(nome) <= 120 or not 1 <= len(matricula) <= 30:
        raise SystemExit("Nome ou matricula invalidos.")
    if len(email) > 150 or not re.fullmatch(r"[a-z0-9][a-z0-9._+-]*@ifbaiano\.edu\.br", email):
        raise SystemExit("E-mail institucional invalido.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        senha = getpass.getpass("Senha do administrador: ")
        confirmar = getpass.getpass("Confirme a senha: ")
    if senha != confirmar or not senha_forte(senha):
        raise SystemExit("As senhas nao coincidem ou nao atendem aos requisitos.")
    hash_senha = generate_password_hash(senha)
    with transacao() as cursor:
        cursor.execute("SELECT id FROM usuarios WHERE perfil='admin' LIMIT 1 FOR UPDATE")
        if cursor.fetchone():
            print("Ja existe administrador. Nenhuma conta foi criada.")
            return
        cursor.execute("SELECT id FROM usuarios WHERE email=%s OR matricula=%s", (email, matricula))
        if cursor.fetchone():
            raise SystemExit("E-mail ou matricula ja cadastrados. Revise a instalacao.")
        cursor.execute("""
            INSERT INTO usuarios (nome, matricula, email, senha_hash,
                                 perfil_solicitado, perfil, status_cadastro, ativo)
            VALUES (%s, %s, %s, %s, 'solicitante', 'admin', 'aprovado', TRUE)
        """, (nome, matricula, email, hash_senha))
        id_admin = cursor.lastrowid
        cursor.execute("INSERT INTO auditoria (usuario_id, acao) VALUES (%s, %s)",
                       (id_admin, "criacao_admin_local"))
    print("Administrador cadastrado. Entre no sistema com o e-mail e a senha escolhidos.")


if __name__ == "__main__":
    main()
