"""Manutenção LOCAL: recuperar a senha de um administrador já existente.

Use somente no computador autorizado do projeto, se nenhum administrador
consegue entrar e a recuperação por e-mail não está disponível.
Não cria contas, não concede perfis e não é uma rota web.
"""
import getpass
import re
import sys
import warnings
from datetime import datetime
from zoneinfo import ZoneInfo

from werkzeug.security import generate_password_hash
from db import transacao


def senha_valida(senha):
    return (
        8 <= len(senha) <= 128
        and re.search(r"[A-Z]", senha)
        and re.search(r"[a-z]", senha)
        and re.search(r"[0-9]", senha)
        and any(not c.isalnum() and not c.isspace() for c in senha)
    )


def main():
    if not sys.stdin.isatty():
        raise SystemExit("Execute este utilitario em um terminal interativo.")
    email = input("E-mail do administrador existente: ").strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9._+-]*@ifbaiano\.edu\.br", email):
        raise SystemExit("Email institucional invalido.")

    # Se o terminal não puder ocultar a senha, interrompa em vez de exibi-la.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        senha = getpass.getpass("Nova senha do administrador: ")
        confirmar = getpass.getpass("Confirme a nova senha: ")
    if senha != confirmar or not senha_valida(senha):
        raise SystemExit("Senha fora dos requisitos ou confirmacao diferente.")

    with transacao() as cursor:
        cursor.execute(
            "SELECT id FROM usuarios WHERE email=%s AND perfil='admin' AND ativo=TRUE AND status_cadastro='aprovado' FOR UPDATE",
            (email,),
        )
        usuario = cursor.fetchone()
        if not usuario:
            raise SystemExit("Conta administrativa ativa nao encontrada.")
        cursor.execute("UPDATE usuarios SET senha_hash=%s WHERE id=%s",
                       (generate_password_hash(senha),usuario["id"]))
        momento=datetime.now(ZoneInfo("America/Bahia")).replace(tzinfo=None)
        cursor.execute("UPDATE tokens_recuperacao SET utilizado_em=%s WHERE usuario_id=%s AND utilizado_em IS NULL",
                       (momento,usuario["id"]))
        cursor.execute("INSERT INTO auditoria (usuario_id,acao) VALUES (%s,%s)",
                       (usuario["id"],"recuperacao_admin_local"))
    print("Senha redefinida. Entre no sistema com a nova senha.")


if __name__ == "__main__":
    main()
