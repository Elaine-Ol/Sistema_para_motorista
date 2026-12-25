import os
import calendar
import secrets
import hmac
import csv
import io
import ssl
import smtplib
from email.message import EmailMessage
import re
from datetime import date, datetime, timedelta
from functools import wraps
from zoneinfo import ZoneInfo

from dotenv import load_dotenv
from flask import Flask, Response, abort, flash, g, redirect, render_template, request, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect

from mysql.connector.errors import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from db import transacao

load_dotenv(interpolate=False)

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ["SECRET_KEY"],
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SEGURO", "1") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=64 * 1024,
)
CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")


def agora():
    return datetime.now(ZoneInfo("America/Bahia")).replace(tzinfo=None)


def auditar(cursor, usuario_id, acao):
    cursor.execute(
        "INSERT INTO auditoria (usuario_id, acao, ip) VALUES (%s, %s, %s)",
        (usuario_id, acao, request.remote_addr),
    )


@app.after_request
def cabecalhos_seguranca(resposta):
    resposta.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; "
        "style-src 'self' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
        "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com; "
        "img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
    )
    resposta.headers["X-Content-Type-Options"] = "nosniff"
    resposta.headers["X-Frame-Options"] = "DENY"
    resposta.headers["Referrer-Policy"] = "same-origin"
    if app.config["SESSION_COOKIE_SECURE"]:
        resposta.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.endpoint != "static":
        resposta.headers["Cache-Control"] = "no-store"
    return resposta


def selo_sessao(senha_hash):
    return hmac.new(app.config["SECRET_KEY"].encode(), senha_hash.encode(), "sha256").hexdigest()


def login_obrigatorio(funcao):
    @wraps(funcao)
    def protegida(*args, **kwargs):
        if "usuario_id" not in session:
            return redirect(url_for("login"))
        with transacao() as cursor:
            cursor.execute(
                "SELECT id, nome, perfil, senha_hash FROM usuarios WHERE id = %s AND ativo = TRUE AND status_cadastro = 'aprovado'",
                (session["usuario_id"],),
            )
            g.usuario = cursor.fetchone()
        if g.usuario is None or not hmac.compare_digest(
            session.get("selo_sessao", ""), selo_sessao(g.usuario["senha_hash"])
        ):
            session.clear()
            return redirect(url_for("login"))
        g.usuario.pop("senha_hash", None)
        return funcao(*args, **kwargs)
    return protegida

# AUTENTICAÇÃO: todas as permissões e sessões são validadas no servidor.
DOMINIO = re.compile(r"[a-z0-9][a-z0-9._+-]*@ifbaiano\.edu\.br", re.IGNORECASE)
HASH_FICTICIO = generate_password_hash(os.urandom(32).hex())
PERFIS_SOLICITADOS = {
    "solicitante": "Solicitante",
    "motorista": "Motorista",
    "responsavel_aprovacao": "Responsável pela aprovação",
    "outro": "Outro",
}
PERFIS = {
    "servidor": "Servidor",
    "motorista": "Motorista",
    "responsavel_aprovacao": "Responsável pela aprovação",
    "admin": "Administrador",
}


def email_institucional(email):
    return len(email) <= 150 and DOMINIO.fullmatch(email) is not None


def senha_forte(senha):
    return (
        8 <= len(senha) <= 128
        and re.search(r"[A-Z]", senha)
        and re.search(r"[a-z]", senha)
        and re.search(r"[0-9]", senha)
        and any(not c.isalnum() and not c.isspace() for c in senha)
    )


@app.route("/login.html", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if "usuario_id" in session:
        return redirect(url_for("tela_inicial"))
    if request.method == "GET":
        return render_template("login.html", email="", lembrar=False, erro=None)
    email = request.form.get("usuario", "").strip().lower()
    senha = request.form.get("senha", "")
    lembrar = request.form.get("lembrar") == "on"
    erro = "E-mail ou senha incorretos."
    if not email_institucional(email):
        erro = "Informe seu e-mail institucional com o domínio @ifbaiano.edu.br."
    elif senha and len(senha) <= 1024:
        with transacao() as cursor:
            cursor.execute(
                """SELECT id, senha_hash, ativo, status_cadastro
                   FROM usuarios WHERE email = %s""", (email,)
            )
            usuario = cursor.fetchone()
            hash_salvo = usuario["senha_hash"] if usuario else HASH_FICTICIO
            senha_correta = check_password_hash(hash_salvo, senha)
            if usuario and senha_correta:
                if usuario["status_cadastro"] == "pendente":
                    erro = "Seu cadastro está pendente de aprovação."
                elif usuario["status_cadastro"] != "aprovado" or not usuario["ativo"]:
                    erro = "Sua conta está inativa ou não foi aprovada."
                else:
                    auditar(cursor, usuario["id"], "login")
                    erro = None
        if erro is None:
            session.clear()
            session["usuario_id"] = usuario["id"]
            session["selo_sessao"] = selo_sessao(usuario["senha_hash"])
            session.permanent = True
            return redirect(url_for("tela_inicial"))
    elif not senha:
        erro = "Informe sua senha."
    return render_template("login.html", email=email, lembrar=lembrar, erro=erro), 401


@app.post("/logout")
@login_obrigatorio
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/cadastro.html", methods=["GET", "POST"])
@app.route("/cadastro", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def cadastro():
    form = {}
    erro = None
    if request.method == "POST":
        form = {k: request.form.get(k, "").strip()
                for k in ("nome", "matricula", "email", "telefone", "perfil", "perfilOutro")}
        form["email"] = form["email"].lower()
        senha = request.form.get("senha", "")
        confirmar = request.form.get("confirmarSenha", "")
        if not (1 <= len(form["nome"]) <= 120 and 1 <= len(form["matricula"]) <= 30):
            erro = "Informe nome (até 120 caracteres) e matrícula (até 30 caracteres)."
        elif not email_institucional(form["email"]):
            erro = "Informe um e-mail institucional válido."
        elif len(form["telefone"]) > 20:
            erro = "Informe um telefone com até 20 caracteres."
        elif form["perfil"] not in PERFIS_SOLICITADOS:
            erro = "Selecione um perfil de acesso."
        elif form["perfil"] == "outro" and not 1 <= len(form["perfilOutro"]) <= 100:
            erro = "Informe seu cargo ou função."
        elif not senha_forte(senha):
            erro = "A senha deve ter de 8 a 128 caracteres, maiúscula, minúscula, número e caractere especial."
        elif senha != confirmar:
            erro = "As senhas não coincidem."
        else:
            try:
                with transacao() as cursor:
                    cursor.execute(
                        """INSERT INTO usuarios
                           (nome, matricula, email, telefone, senha_hash, perfil_solicitado,
                            especificacao_perfil, perfil, status_cadastro, ativo)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,'servidor','pendente',FALSE)""",
                        (form["nome"], form["matricula"], form["email"],
                         form["telefone"] or None, generate_password_hash(senha),
                         form["perfil"], form["perfilOutro"] if form["perfil"] == "outro" else None)
                    )
                    auditar(cursor, cursor.lastrowid, "cadastro_solicitado")
                flash("Cadastro enviado! Aguarde a aprovação do administrador.", "sucesso")
                return redirect(url_for("login"))
            except IntegrityError as exc:
                if exc.errno != 1062:
                    raise
                erro = "Não foi possível cadastrar: e-mail ou matrícula já utilizado."
    return render_template("cadastro.html", form=form, erro=erro)


def admin_obrigatorio(funcao):
    @wraps(funcao)
    @login_obrigatorio
    def protegida(*args, **kwargs):
        if g.usuario["perfil"] != "admin":
            abort(403)
        return funcao(*args, **kwargs)
    return protegida


@app.get("/usuarios.html")
@app.get("/usuarios")
@admin_obrigatorio
def usuarios():
    q = request.args.get("q", "").strip()[:150]
    with transacao() as cursor:
        cursor.execute(
            """SELECT id,nome,matricula,email,perfil_solicitado,especificacao_perfil,
                      perfil,status_cadastro,ativo FROM usuarios ORDER BY
                      (status_cadastro = 'pendente') DESC, nome"""
        )
        lista = cursor.fetchall()
    if q:
        lista = [u for u in lista if any(q.casefold() in str(u[c]).casefold()
                 for c in ("nome","matricula","email"))]
    return render_template("usuarios.html", usuarios=lista, q=q,
                           perfis=PERFIS, pedidos=PERFIS_SOLICITADOS)


@app.post("/usuarios/<int:usuario_id>/analisar")
@admin_obrigatorio
def analisar_usuario(usuario_id):
    acao = request.form.get("acao")
    perfil = request.form.get("perfil")
    if acao not in ("aprovar", "rejeitar"):
        abort(400)
    if acao == "aprovar" and perfil not in ("servidor", "motorista", "responsavel_aprovacao"):
        abort(400)
    with transacao() as cursor:
        cursor.execute(
            "SELECT id,nome,status_cadastro FROM usuarios WHERE id=%s FOR UPDATE",
            (usuario_id,)
        )
        alvo = cursor.fetchone()
        if not alvo or alvo["status_cadastro"] != "pendente":
            flash("O cadastro não está pendente.", "erro")
            return redirect(url_for("usuarios"))
        if acao == "aprovar":
            cursor.execute(
                "UPDATE usuarios SET perfil=%s,status_cadastro='aprovado',ativo=TRUE WHERE id=%s",
                (perfil, usuario_id)
            )
            if perfil == "motorista":
                cursor.execute(
                    "INSERT INTO motoristas (nome,usuario_id,ativo) VALUES (%s,%s,TRUE)",
                    (alvo["nome"], usuario_id)
                )
        else:
            cursor.execute(
                "UPDATE usuarios SET status_cadastro='rejeitado',ativo=FALSE WHERE id=%s",
                (usuario_id,)
            )
        notificar(cursor, usuario_id, "Seu cadastro foi aprovado." if acao == "aprovar" else "Seu cadastro foi rejeitado.")
        auditar(cursor, g.usuario["id"], f"cadastro_{acao}:{usuario_id}")
    flash("Cadastro analisado com sucesso.", "sucesso")
    return redirect(url_for("usuarios"))


@app.get("/tela_inicial.html")
@app.get("/tela-inicial")
@login_obrigatorio
def tela_inicial():
    hoje = agora().date()
    ano = request.args.get("ano", hoje.year, type=int)
    mes = request.args.get("mes", hoje.month, type=int)
    if not (1900 <= ano <= 2100 and 1 <= mes <= 12):
        return redirect(url_for("tela_inicial"))
    inicio_mes = date(ano, mes, 1)
    fim_mes = date(ano + (mes == 12), mes % 12 + 1, 1)
    anterior = inicio_mes - timedelta(days=1)
    termo = request.args.get("q", "").strip()[:100]
    with transacao() as cursor:
        cursor.execute(
            """SELECT r.id,r.destino,r.data_saida,r.data_retorno,r.veiculo_id,
                      v.identificador,v.modelo FROM reservas r
               JOIN veiculos v ON v.id = r.veiculo_id
               WHERE r.status='aprovada' AND r.data_saida < %s
                   AND r.data_retorno > %s ORDER BY r.data_saida""",
            (fim_mes, inicio_mes)
        )
        viagens = cursor.fetchall()
        sql = """SELECT COUNT(*) AS total FROM reservas
                 WHERE status='pendente' AND data_saida < %s AND data_retorno > %s"""
        args = (fim_mes, inicio_mes)
        if g.usuario["perfil"] not in ("admin", "responsavel_aprovacao"):
            sql += " AND solicitante_id=%s"
            args += (g.usuario["id"],)
        cursor.execute(sql, args)
        total_pendentes = cursor.fetchone()["total"]
    filtradas = viagens
    if termo:
        filtradas = [v for v in viagens if termo.casefold() in
                     (v["destino"]+" "+v["identificador"]+" "+v["modelo"]).casefold()]
    dias = []
    for semana in calendar.Calendar(firstweekday=6).monthdatescalendar(ano, mes):
        for dia in semana:
            inicio_dia = datetime.combine(dia, datetime.min.time())
            fim_dia = inicio_dia + timedelta(days=1)
            eventos = [v for v in filtradas if dia.month == mes
                       and v["data_saida"] < fim_dia and v["data_retorno"] > inicio_dia]
            dias.append({"dia":dia, "fora":dia.month != mes, "hoje":dia == hoje, "eventos":eventos})
    nomes_meses = ("Janeiro","Fevereiro","Março","Abril","Maio","Junho",
                   "Julho","Agosto","Setembro","Outubro","Novembro","Dezembro")
    return render_template("tela_inicial.html", dias=dias, ano=ano, mes=mes, hoje=hoje,
                           titulo_mes=nomes_meses[mes-1], anterior=anterior, proximo=fim_mes,
                           q=termo, total_viagens=len(viagens),
                           total_veiculos=len({v["veiculo_id"] for v in viagens}),
                           total_pendentes=total_pendentes, total_filtradas=len(filtradas))


@app.get("/secao/<secao>")
@login_obrigatorio
def em_integracao(secao):
    migradas = {"veiculos":"consultar_veiculos","minhas-reservas":"minhas_reservas",
                "solicitacoes":"aprovar_solicitacoes","notificacoes":"notificacoes","perfil":"perfil",
                "manutencao":"manutencao","relatorios":"relatorios"}
    if secao not in migradas:
        abort(404)
    return redirect(url_for(migradas[secao]))


def validar(form):
    try:
        dados = {
            "veiculo_id": int(form.get("veiculo_id", "")),
            "motorista_id": int(form.get("motorista_id", "")),
            "saida": datetime.strptime(
                f"{form.get('data_saida')} {form.get('hora_saida')}", "%Y-%m-%d %H:%M"),
            "retorno": datetime.strptime(
                f"{form.get('data_retorno')} {form.get('hora_retorno')}", "%Y-%m-%d %H:%M"),
        }
    except ValueError:
        return None, "Preencha todos os campos corretamente."

    dados["destino"] = form.get("destino", "").strip()
    dados["finalidade"] = form.get("finalidade", "").strip().replace("\r\n", "\n")

    if not 1 <= len(dados["destino"]) <= 150:
        return None, "Informe um destino com até 150 caracteres."
    if not 1 <= len(dados["finalidade"]) <= 500:
        return None, "Informe uma finalidade com até 500 caracteres."
    if dados["saida"] <= agora():
        return None, "A saída precisa ser no futuro."
    if dados["retorno"] <= dados["saida"]:
        return None, "O retorno precisa ser depois da saída."
    if dados["retorno"] - dados["saida"] > timedelta(days=30):
        return None, "O período máximo é de 30 dias."
    return dados, None


def salvar_reserva(dados):
    with transacao() as cursor:
        # FOR UPDATE impede duas reservas simultâneas do mesmo veículo/motorista
        cursor.execute(
            "SELECT id FROM veiculos WHERE id = %s AND situacao = 'disponivel' FOR UPDATE",
            (dados["veiculo_id"],))
        if cursor.fetchone() is None:
            return "Veículo indisponível."
        cursor.execute(
            "SELECT id FROM motoristas WHERE id = %s AND ativo = TRUE FOR UPDATE",
            (dados["motorista_id"],))
        if cursor.fetchone() is None:
            return "Motorista indisponível."
        if possui_movimentacao_aberta(cursor, "veiculo_id", dados["veiculo_id"]) or possui_movimentacao_aberta(cursor, "motorista_id", dados["motorista_id"]):
            return "Há uma movimentação ainda não encerrada."
        if manutencao_conflitante(cursor,dados["veiculo_id"],dados["saida"],dados["retorno"]):
            return "O veículo possui manutenção agendada nesse período."
        if conflito_reserva(cursor, dados["veiculo_id"], dados["motorista_id"], dados["saida"], dados["retorno"]):
            return "Veículo ou motorista já reservado nesse período."
        cursor.execute(
            """INSERT INTO reservas (solicitante_id, veiculo_id, motorista_id,
                   data_saida, data_retorno, destino, finalidade)
               VALUES (%s, %s, %s, %s, %s, %s, %s)""",
            (g.usuario["id"], dados["veiculo_id"], dados["motorista_id"],
             dados["saida"], dados["retorno"], dados["destino"], dados["finalidade"]))
        reserva_id = cursor.lastrowid
        notificar(cursor,g.usuario["id"], f"Sua reserva #{reserva_id} foi enviada para análise.", reserva_id, dados["veiculo_id"])
        notificar_aprovadores(cursor,f"Nova solicitação de reserva #{reserva_id}.",reserva_id)
        auditar(cursor, g.usuario["id"], f"reserva_criada:{reserva_id}")
    return None


@app.route("/", methods=["GET"])
def inicio():
    return redirect(url_for("tela_inicial" if "usuario_id" in session else "login"))


@app.route("/reservas/nova", methods=["GET", "POST"])
@login_obrigatorio
@limiter.limit("10 per minute", methods=["POST"])
def solicitar_reserva():
    if request.method == "POST":
        dados, erro = validar(request.form)
        if not erro:
            erro = salvar_reserva(dados)
        if not erro:
            flash("Solicitação enviada com sucesso! Aguarde a aprovação.", "sucesso")
            return redirect(url_for("minhas_reservas"))
        flash(erro,"erro")

    with transacao() as cursor:
        cursor.execute("SELECT id, placa, marca, modelo, tipo FROM veiculos "
                       "WHERE situacao = 'disponivel' ORDER BY modelo")
        veiculos = cursor.fetchall()
        cursor.execute("SELECT id, nome FROM motoristas WHERE ativo = TRUE ORDER BY nome")
        motoristas = cursor.fetchall()
    return render_template("solicitacoes_reservas.html", veiculos=veiculos,
                       motoristas=motoristas, form=request.form if request.method == "POST" else {"veiculo_id":request.args.get("veiculo_id","")})




# =============================================================================
# FROTA, MOTORISTAS, RESERVAS, PERFIL E NOTIFICAÇÕES
# =============================================================================

TIPOS_VEICULO = {
    "carro": "Carro", "caminhonete": "Caminhonete", "van": "Van",
    "micro-onibus": "Micro-ônibus", "onibus": "Ônibus",
    "utilitario": "Utilitário", "suv": "SUV",
}
SITUACOES = {
    "disponivel": "Disponível", "reservado": "Reservado", "em_uso": "Em uso",
    "manutencao": "Manutenção", "inativo": "Inativo",
}
STATUS_RESERVA = {
    "pendente": "Pendente", "aprovada": "Aprovada",
    "rejeitada": "Rejeitada", "cancelada": "Cancelada",
}


def notificar(cursor, usuario_id, mensagem, reserva_id=None, veiculo_id=None):
    cursor.execute(
        """INSERT INTO notificacoes (usuario_id, mensagem, reserva_id, veiculo_id)
           VALUES (%s, %s, %s, %s)""",
        (usuario_id, mensagem, reserva_id, veiculo_id),
    )


def notificar_aprovadores(cursor, mensagem, reserva_id):
    cursor.execute(
        """INSERT INTO notificacoes (usuario_id, mensagem, reserva_id)
           SELECT id, %s, %s FROM usuarios
           WHERE perfil IN ('admin','responsavel_aprovacao')
             AND ativo=TRUE AND status_cadastro='aprovado' AND id<>%s""",
        (mensagem, reserva_id, g.usuario["id"]),
    )


def pode_aprovar():
    return g.usuario["perfil"] in ("admin", "responsavel_aprovacao")


def aprovador_obrigatorio(funcao):
    @wraps(funcao)
    @login_obrigatorio
    def protegida(*args, **kwargs):
        if not pode_aprovar():
            abort(403)
        return funcao(*args, **kwargs)
    return protegida


def periodo_consulta():
    inicio_txt = request.args.get("inicio", "")
    fim_txt = request.args.get("fim", "")
    hoje = agora().date()
    if not inicio_txt and not fim_txt:
        return hoje, hoje, ""
    try:
        inicio, fim = date.fromisoformat(inicio_txt), date.fromisoformat(fim_txt)
        if not (1900 <= inicio.year <= fim.year <= 2100 and inicio <= fim):
            raise ValueError
        return inicio, fim, ""
    except ValueError:
        return hoje, hoje, "Informe um período de início e fim válido."


@app.get("/consultar_veiculos.html")
@app.get("/veiculos")
@login_obrigatorio
def consultar_veiculos():
    inicio, fim, erro = periodo_consulta()
    if erro:
        flash(erro, "erro")
    fim_exclusivo = fim + timedelta(days=1)
    q = request.args.get("q", "").strip()[:100]
    tipo = request.args.get("tipo", "")
    situacao = request.args.get("situacao", "")
    with transacao() as cursor:
        cursor.execute(
            """SELECT v.*,
                   CASE WHEN v.situacao <> 'disponivel' THEN v.situacao
                        WHEN EXISTS (
                            SELECT 1 FROM movimentacoes_veiculos mv
                            JOIN reservas r ON r.id=mv.reserva_id
                            WHERE r.veiculo_id=v.id AND mv.retirada_em IS NOT NULL
                            AND mv.devolucao_em IS NULL
                        ) THEN 'em_uso'
                        WHEN EXISTS (
                            SELECT 1 FROM manutencoes m WHERE m.veiculo_id=v.id
                            AND m.status IN ('pendente','em_andamento')
                            AND m.data_inicio < %s
                            AND (m.previsao_termino IS NULL OR DATE_ADD(m.previsao_termino,INTERVAL 1 DAY)>%s)
                        ) THEN 'manutencao'
                        WHEN EXISTS (
                            SELECT 1 FROM reservas r WHERE r.veiculo_id=v.id
                            AND r.status IN ('pendente','aprovada')
                            AND r.data_saida < %s AND r.data_retorno > %s
                        ) THEN 'reservado' ELSE 'disponivel' END AS situacao_consulta
               FROM veiculos v ORDER BY v.marca,v.modelo,v.placa""",
            (fim_exclusivo, inicio, fim_exclusivo, inicio),
        )
        frota = cursor.fetchall()
    if q:
        frota = [v for v in frota if q.casefold() in
                 " ".join(str(v[c]) for c in ("identificador","placa","marca","modelo")).casefold()]
    if tipo in TIPOS_VEICULO:
        frota = [v for v in frota if v["tipo"] == tipo]
    if situacao in SITUACOES:
        frota = [v for v in frota if v["situacao_consulta"] == situacao]
    return render_template("consultar_veiculos.html", frota=frota, tipos=TIPOS_VEICULO,
                           situacoes=SITUACOES, inicio=inicio, fim=fim,
                           q=q, tipo=tipo, situacao=situacao)


def dados_veiculo(form):
    d = {k: form.get(k, "").strip()
         for k in ("identificador","placa","marca","modelo","ano","tipo","situacao")}
    d["placa"] = re.sub(r"[\s-]", "", d["placa"].upper())
    if not re.fullmatch(r"[A-Z]{3}[0-9][A-Z0-9][0-9]{2}", d["placa"]):
        return d, "Informe uma placa brasileira válida."
    if not 1 <= len(d["marca"]) <= 50 or not 1 <= len(d["modelo"]) <= 80:
        return d, "Informe marca e modelo."
    try:
        ano = int(d["ano"])
    except ValueError:
        return d, "Informe um ano válido."
    if not 1900 <= ano <= agora().year + 1:
        return d, "Ano do veículo fora do intervalo permitido."
    if d["tipo"] not in TIPOS_VEICULO:
        return d, "Selecione o tipo do veículo."
    if d["situacao"] not in ("disponivel", "inativo"):
        return d, "Escolha disponível ou inativo; a manutenção é registrada separadamente."
    if len(d["identificador"]) > 30:
        return d, "O identificador deve possuir no máximo 30 caracteres."
    return d, None


def possui_reserva_ativa(cursor, campo, id_registro):
    # Campo vem de chamadas internas, nunca dos parâmetros HTTP.
    if campo not in ("veiculo_id", "motorista_id"):
        raise ValueError("Campo inválido")
    cursor.execute(
        f"""SELECT id FROM reservas WHERE {campo}=%s AND status IN ('pendente','aprovada')
            AND data_retorno > %s LIMIT 1 FOR UPDATE""",
        (id_registro, agora())
    )
    return cursor.fetchone() is not None


def possui_movimentacao_aberta(cursor, campo, id_registro):
    if campo not in ("veiculo_id", "motorista_id"):
        raise ValueError("Campo inválido")
    cursor.execute(
        f"""SELECT mv.id FROM movimentacoes_veiculos mv JOIN reservas r ON r.id=mv.reserva_id
            WHERE r.{campo}=%s AND mv.retirada_em IS NOT NULL AND mv.devolucao_em IS NULL
            LIMIT 1 FOR UPDATE""",
        (id_registro,)
    )
    return cursor.fetchone() is not None


@app.route("/cadastro_veiculo.html", methods=["GET","POST"])
@app.route("/veiculos/novo", methods=["GET","POST"])
@admin_obrigatorio
def cadastro_veiculo():
    d = {"situacao": "disponivel"}
    if request.method == "POST":
        d, erro = dados_veiculo(request.form)
        if not erro:
            try:
                if not d["identificador"]:
                    d["identificador"] = "V-" + secrets.token_hex(5).upper()
                with transacao() as cursor:
                    cursor.execute(
                        """INSERT INTO veiculos (identificador,placa,marca,modelo,ano,tipo,situacao)
                           VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                        tuple(d[k] for k in ("identificador","placa","marca","modelo","ano","tipo","situacao"))
                    )
                    auditar(cursor, g.usuario["id"], f"veiculo_criado:{cursor.lastrowid}")
                flash("Veículo cadastrado com sucesso.", "sucesso")
                return redirect(url_for("consultar_veiculos"))
            except IntegrityError as exc:
                if exc.errno != 1062:
                    raise
                erro = "Já existe um veículo com essa placa ou identificador."
        flash(erro, "erro")
    return render_template("cadastro_veiculo.html", d=d, tipos=TIPOS_VEICULO, editar=False,
                           ano_max=agora().year+1, veiculo_id=None)


@app.route("/veiculos/<int:veiculo_id>/editar", methods=["GET","POST"])
@admin_obrigatorio
def editar_veiculo(veiculo_id):
    with transacao() as cursor:
        cursor.execute("SELECT * FROM veiculos WHERE id=%s", (veiculo_id,))
        atual = cursor.fetchone()
    if not atual:
        abort(404)
    d = atual
    if request.method == "POST":
        d, erro = dados_veiculo(request.form)
        if not d["identificador"]:
            erro = "Informe o identificador."
        if not erro:
            try:
                with transacao() as cursor:
                    cursor.execute("SELECT situacao FROM veiculos WHERE id=%s FOR UPDATE", (veiculo_id,))
                    v = cursor.fetchone()
                    if not v:
                        abort(404)
                    if v["situacao"] == "manutencao":
                        erro = "Conclua a manutenção antes de alterar a condição operacional."
                    elif d["situacao"] == "inativo" and (
                        possui_reserva_ativa(cursor, "veiculo_id", veiculo_id)
                        or possui_movimentacao_aberta(cursor, "veiculo_id", veiculo_id)
                        or manutencao_conflitante(cursor,veiculo_id,agora(),date(9999,12,31))
                    ):
                        erro = "O veículo possui reserva, movimentação ou manutenção ativa/agendada."
                    else:
                        cursor.execute(
                            """UPDATE veiculos SET identificador=%s,placa=%s,marca=%s,
                               modelo=%s,ano=%s,tipo=%s,situacao=%s WHERE id=%s""",
                            tuple(d[k] for k in ("identificador","placa","marca","modelo","ano","tipo","situacao"))+(veiculo_id,)
                        )
                        auditar(cursor, g.usuario["id"], f"veiculo_editado:{veiculo_id}")
                if not erro:
                    flash("Veículo atualizado.", "sucesso")
                    return redirect(url_for("consultar_veiculos"))
            except IntegrityError as exc:
                if exc.errno != 1062:
                    raise
                erro = "Placa ou identificador já utilizado."
        flash(erro, "erro")
    return render_template("cadastro_veiculo.html", d=d, tipos=TIPOS_VEICULO, editar=True,
                           ano_max=agora().year+1, veiculo_id=veiculo_id)


@app.route("/motoristas", methods=["GET","POST"])
@admin_obrigatorio
def motoristas():
    if request.method == "POST":
        nome = request.form.get("nome", "").strip()
        if not 1 <= len(nome) <= 120:
            flash("Informe um nome válido.", "erro")
        else:
            with transacao() as cursor:
                cursor.execute("INSERT INTO motoristas (nome,ativo) VALUES (%s,TRUE)", (nome,))
                auditar(cursor, g.usuario["id"], f"motorista_criado:{cursor.lastrowid}")
            flash("Motorista cadastrado.", "sucesso")
        return redirect(url_for("motoristas"))
    with transacao() as cursor:
        cursor.execute(
            """SELECT m.id,m.nome,m.ativo,m.usuario_id,u.email FROM motoristas m
               LEFT JOIN usuarios u ON u.id=m.usuario_id ORDER BY m.nome"""
        )
        lista = cursor.fetchall()
    return render_template("motoristas.html", motoristas=lista)


@app.post("/motoristas/<int:motorista_id>/situacao")
@admin_obrigatorio
def situacao_motorista(motorista_id):
    acao = request.form.get("acao")
    if acao not in ("ativar","inativar"):
        abort(400)
    with transacao() as cursor:
        cursor.execute("SELECT id,usuario_id FROM motoristas WHERE id=%s FOR UPDATE", (motorista_id,))
        m = cursor.fetchone()
        if not m:
            abort(404)
        if m["usuario_id"] is not None:
            flash("Gerencie a situação do motorista vinculado pela tela de usuários.", "erro")
        elif acao == "inativar" and (
            possui_reserva_ativa(cursor, "motorista_id", motorista_id)
            or possui_movimentacao_aberta(cursor, "motorista_id", motorista_id)
        ):
            flash("O motorista possui reserva ou movimentação ativa.", "erro")
        else:
            cursor.execute("UPDATE motoristas SET ativo=%s WHERE id=%s", (acao=="ativar", motorista_id))
            auditar(cursor, g.usuario["id"], f"motorista_{acao}:{motorista_id}")
            flash("Situação do motorista atualizada.", "sucesso")
    return redirect(url_for("motoristas"))


RESERVAS_QUERY = """
    SELECT r.*, u.nome AS solicitante, v.placa, v.marca, v.modelo, v.identificador,
           m.nome AS motorista, a.nome AS aprovador,
           mv.retirada_em, mv.devolucao_em, mv.km_retirada, mv.km_devolucao, mv.observacoes AS observacoes_movimentacao
    FROM reservas r JOIN usuarios u ON u.id=r.solicitante_id
    JOIN veiculos v ON v.id=r.veiculo_id JOIN motoristas m ON m.id=r.motorista_id
    LEFT JOIN usuarios a ON a.id=r.aprovador_id
    LEFT JOIN movimentacoes_veiculos mv ON mv.reserva_id=r.id
"""


def listar_reservas(todas=False):
    status = request.args.get("status", "")
    q = request.args.get("q", "").strip()[:100]
    inicio = request.args.get("inicio", "")
    fim = request.args.get("fim", "")
    sql = RESERVAS_QUERY + " WHERE 1=1"
    parametros = []
    if not todas:
        sql += " AND r.solicitante_id=%s"
        parametros.append(g.usuario["id"])
    if status in STATUS_RESERVA:
        sql += " AND r.status=%s"
        parametros.append(status)
    if q:
        sql += " AND (r.destino LIKE %s OR u.nome LIKE %s OR v.placa LIKE %s OR v.modelo LIKE %s)"
        parametros.extend(["%"+q+"%"]*4)
    if inicio or fim:
        try:
            data_ini = date.fromisoformat(inicio) if inicio else None
            data_fim = date.fromisoformat(fim) if fim else None
            if data_ini and not 1900 <= data_ini.year <= 2100:
                raise ValueError
            if data_fim and not 1900 <= data_fim.year <= 2100:
                raise ValueError
            if data_ini and data_fim and data_fim < data_ini:
                raise ValueError
            if data_ini:
                sql += " AND r.data_retorno > %s"
                parametros.append(data_ini)
            if data_fim:
                sql += " AND r.data_saida < %s"
                parametros.append(data_fim+timedelta(days=1))
        except ValueError:
            flash("Informe um período válido.", "erro")
            inicio = fim = ""
    sql += " ORDER BY (r.status='pendente') DESC,r.data_saida DESC, r.id DESC"
    with transacao() as cursor:
        cursor.execute(sql, tuple(parametros))
        lista = cursor.fetchall()
    return lista, status, q, inicio, fim


@app.get("/minhas_reservas.html")
@app.get("/minhas-reservas")
@login_obrigatorio
def minhas_reservas():
    lista, status, q, inicio, fim = listar_reservas()
    return render_template("minhas_reservas.html", reservas=lista, status=status,
                           q=q, inicio=inicio, fim=fim, status_nomes=STATUS_RESERVA, agora=agora())


@app.get("/aprovar_solicitacoes.html")
@app.get("/solicitacoes")
@aprovador_obrigatorio
def aprovar_solicitacoes():
    lista, status, q, inicio, fim = listar_reservas(todas=True)
    return render_template("aprovar_solicitacoes.html", reservas=lista, status=status,
                           q=q, inicio=inicio, fim=fim, status_nomes=STATUS_RESERVA, agora=agora())


@app.get("/reservas/<int:reserva_id>")
@login_obrigatorio
def detalhes_reserva(reserva_id):
    with transacao() as cursor:
        cursor.execute(RESERVAS_QUERY + " WHERE r.id=%s", (reserva_id,))
        r = cursor.fetchone()
    if not r:
        abort(404)
    if r["solicitante_id"] != g.usuario["id"] and not pode_aprovar():
        abort(403)
    return render_template("detalhes_reserva.html", r=r, status_nomes=STATUS_RESERVA,
                           pode_aprovar=pode_aprovar(), agora=agora())


def conflito_reserva(cursor, veiculo_id, motorista_id, saida, retorno, ignorar_id=0):
    cursor.execute(
        """SELECT id FROM reservas
           WHERE status IN ('pendente','aprovada') AND id<>%s
             AND (veiculo_id=%s OR motorista_id=%s)
             AND data_saida < %s AND data_retorno > %s
           LIMIT 1 FOR UPDATE""",
        (ignorar_id, veiculo_id, motorista_id, retorno, saida),
    )
    return cursor.fetchone() is not None


@app.route("/reservas/<int:reserva_id>/editar", methods=["GET","POST"])
@login_obrigatorio
def editar_reserva(reserva_id):
    with transacao() as cursor:
        cursor.execute("SELECT * FROM reservas WHERE id=%s", (reserva_id,))
        original = cursor.fetchone()
    if not original:
        abort(404)
    if original["solicitante_id"] != g.usuario["id"]:
        abort(403)
    if original["status"] != "pendente" or original["data_saida"] <= agora():
        flash("Somente suas reservas pendentes, antes da saída, podem ser alteradas.", "erro")
        return redirect(url_for("detalhes_reserva", reserva_id=reserva_id))
    form = {
        "veiculo_id":str(original["veiculo_id"]), "motorista_id":str(original["motorista_id"]),
        "data_saida":original["data_saida"].strftime("%Y-%m-%d"), "hora_saida":original["data_saida"].strftime("%H:%M"),
        "data_retorno":original["data_retorno"].strftime("%Y-%m-%d"), "hora_retorno":original["data_retorno"].strftime("%H:%M"),
        "destino":original["destino"], "finalidade":original["finalidade"],
    }
    if request.method == "POST":
        form = request.form
        dados, erro = validar(form)
        if not erro:
            with transacao() as cursor:
                # Bloquear recursos antigos e novos em ordem determinística.
                veiculos_ids = sorted({original["veiculo_id"], dados["veiculo_id"]})
                motoristas_ids = sorted({original["motorista_id"], dados["motorista_id"]})
                veiculos_bloqueados = {}
                motoristas_bloqueados = {}
                for vid in veiculos_ids:
                    cursor.execute("SELECT id,situacao FROM veiculos WHERE id=%s FOR UPDATE", (vid,))
                    veiculos_bloqueados[vid] = cursor.fetchone()
                for mid in motoristas_ids:
                    cursor.execute("SELECT id,ativo FROM motoristas WHERE id=%s FOR UPDATE", (mid,))
                    motoristas_bloqueados[mid] = cursor.fetchone()
                cursor.execute("SELECT * FROM reservas WHERE id=%s FOR UPDATE", (reserva_id,))
                atual = cursor.fetchone()
                v = veiculos_bloqueados[dados["veiculo_id"]]
                m = motoristas_bloqueados[dados["motorista_id"]]
                if atual["status"] != "pendente" or atual["data_saida"] <= agora() or (
                    atual["veiculo_id"],atual["motorista_id"]
                ) != (original["veiculo_id"],original["motorista_id"]):
                    erro = "A reserva foi modificada ou analisada. Abra os detalhes novamente."
                elif not v or v["situacao"] != "disponivel" or not m or not m["ativo"]:
                    erro = "Veículo ou motorista indisponível."
                elif possui_movimentacao_aberta(cursor,"veiculo_id",v["id"]) or possui_movimentacao_aberta(cursor,"motorista_id",m["id"]):
                    erro = "Há uma movimentação ainda não encerrada."
                elif manutencao_conflitante(cursor,v["id"],dados["saida"],dados["retorno"]):
                    erro = "O veículo possui manutenção agendada nesse período."
                elif conflito_reserva(cursor,v["id"],m["id"],dados["saida"],dados["retorno"],reserva_id):
                    erro = "Veículo ou motorista já reservado nesse período."
                else:
                    cursor.execute(
                        """UPDATE reservas SET veiculo_id=%s,motorista_id=%s,data_saida=%s,
                        data_retorno=%s,destino=%s,finalidade=%s WHERE id=%s""",
                        (v["id"],m["id"],dados["saida"],dados["retorno"],dados["destino"],dados["finalidade"],reserva_id)
                    )
                    notificar_aprovadores(cursor,f"A solicitação #{reserva_id} foi alterada.",reserva_id)
                    auditar(cursor,g.usuario["id"],f"reserva_editada:{reserva_id}")
        if not erro:
            flash("Reserva alterada. Aguarde a aprovação.", "sucesso")
            return redirect(url_for("detalhes_reserva", reserva_id=reserva_id))
        flash(erro,"erro")
    with transacao() as cursor:
        cursor.execute("SELECT id,placa,marca,modelo,tipo FROM veiculos WHERE situacao='disponivel' ORDER BY modelo")
        veiculos = cursor.fetchall()
        cursor.execute("SELECT id,nome FROM motoristas WHERE ativo=TRUE ORDER BY nome")
        motoristas = cursor.fetchall()
    return render_template("solicitacoes_reservas.html",veiculos=veiculos,motoristas=motoristas,
                           form=form,edicao_id=reserva_id)


@app.post("/reservas/<int:reserva_id>/analisar")
@aprovador_obrigatorio
def analisar_reserva(reserva_id):
    acao = request.form.get("acao")
    motivo = request.form.get("motivo", "").strip()
    if acao not in ("aprovar","rejeitar"):
        abort(400)
    if acao == "rejeitar" and not 1 <= len(motivo) <= 500:
        flash("Informe o motivo da rejeição (até 500 caracteres).", "erro")
        return redirect(url_for("detalhes_reserva", reserva_id=reserva_id))
    with transacao() as cursor:
        cursor.execute("SELECT veiculo_id,motorista_id FROM reservas WHERE id=%s", (reserva_id,))
        ids = cursor.fetchone()
        if not ids:
            abort(404)
        # Mesma ordem de bloqueio utilizada na criação de uma reserva.
        cursor.execute("SELECT id,situacao FROM veiculos WHERE id=%s FOR UPDATE", (ids["veiculo_id"],))
        v = cursor.fetchone()
        cursor.execute("SELECT id,ativo FROM motoristas WHERE id=%s FOR UPDATE", (ids["motorista_id"],))
        m = cursor.fetchone()
        cursor.execute("SELECT * FROM reservas WHERE id=%s FOR UPDATE", (reserva_id,))
        r = cursor.fetchone()
        erro = None
        if r["status"] != "pendente":
            erro = "Esta solicitação já foi analisada."
        elif (r["veiculo_id"],r["motorista_id"]) != (ids["veiculo_id"],ids["motorista_id"]):
            erro = "A reserva foi alterada. Abra os detalhes novamente."
        elif acao == "aprovar":
            if r["data_saida"] <= agora():
                erro = "A data de saída já passou."
            elif not v or v["situacao"] != "disponivel" or not m or not m["ativo"]:
                erro = "Veículo ou motorista indisponível."
            elif possui_movimentacao_aberta(cursor,"veiculo_id",v["id"]) or possui_movimentacao_aberta(cursor,"motorista_id",m["id"]):
                erro = "Há uma movimentação ainda não encerrada."
            elif manutencao_conflitante(cursor,v["id"],r["data_saida"],r["data_retorno"]):
                erro = "O veículo possui manutenção agendada nesse período."
            elif conflito_reserva(cursor,v["id"],m["id"],r["data_saida"],r["data_retorno"],reserva_id):
                erro = "Existe uma reserva conflitante."
        if erro:
            flash(erro, "erro")
        else:
            novo_status = "aprovada" if acao=="aprovar" else "rejeitada"
            cursor.execute(
                """UPDATE reservas SET status=%s,aprovador_id=%s,analisado_em=%s,
                   motivo_rejeicao=%s WHERE id=%s""",
                (novo_status, g.usuario["id"], agora(),
                 motivo if acao=="rejeitar" else None, reserva_id)
            )
            notificar(cursor, r["solicitante_id"],
                      f"Sua reserva #{reserva_id} foi {novo_status}.",
                      reserva_id, r["veiculo_id"])
            auditar(cursor,g.usuario["id"],f"reserva_{acao}:{reserva_id}")
            flash("Solicitação analisada com sucesso.", "sucesso")
    return redirect(url_for("detalhes_reserva", reserva_id=reserva_id))


@app.post("/reservas/<int:reserva_id>/cancelar")
@login_obrigatorio
def cancelar_reserva(reserva_id):
    with transacao() as cursor:
        cursor.execute("SELECT * FROM reservas WHERE id=%s FOR UPDATE", (reserva_id,))
        r = cursor.fetchone()
        if not r:
            abort(404)
        if r["solicitante_id"] != g.usuario["id"] and not pode_aprovar():
            abort(403)
        if r["status"] not in ("pendente","aprovada") or r["data_saida"] <= agora():
            flash("Somente reservas pendentes ou aprovadas, antes da saída, podem ser canceladas.", "erro")
        else:
            cursor.execute("SELECT id FROM movimentacoes_veiculos WHERE reserva_id=%s AND retirada_em IS NOT NULL", (reserva_id,))
            if cursor.fetchone():
                flash("Não é possível cancelar uma reserva com retirada registrada.", "erro")
            else:
                cursor.execute("UPDATE reservas SET status='cancelada' WHERE id=%s", (reserva_id,))
                notificar(cursor,r["solicitante_id"],f"Reserva #{reserva_id} cancelada.",reserva_id,r["veiculo_id"])
                notificar_aprovadores(cursor,f"A reserva #{reserva_id} foi cancelada.",reserva_id)
                auditar(cursor,g.usuario["id"],f"reserva_cancelada:{reserva_id}")
                flash("Reserva cancelada.", "sucesso")
    return redirect(url_for("detalhes_reserva", reserva_id=reserva_id))


@app.get("/notificacoes.html")
@app.get("/notificacoes")
@login_obrigatorio
def notificacoes():
    filtro = request.args.get("filtro","todas")
    sql = "SELECT id,mensagem,lida,criado_em,reserva_id FROM notificacoes WHERE usuario_id=%s"
    if filtro == "nao-lidas":
        sql += " AND lida=FALSE"
    elif filtro == "lidas":
        sql += " AND lida=TRUE"
    else:
        filtro = "todas"
    with transacao() as cursor:
        cursor.execute(sql+" ORDER BY criado_em DESC,id DESC",(g.usuario["id"],))
        lista = cursor.fetchall()
    return render_template("notificacoes.html", notificacoes=lista, filtro=filtro)


@app.post("/notificacoes/<int:notificacao_id>/ler")
@login_obrigatorio
def ler_notificacao(notificacao_id):
    with transacao() as cursor:
        cursor.execute(
            """UPDATE notificacoes SET lida=TRUE,lida_em=%s
               WHERE id=%s AND usuario_id=%s AND lida=FALSE""",
            (agora(),notificacao_id,g.usuario["id"])
        )
    return redirect(url_for("notificacoes"))


@app.post("/notificacoes/ler-todas")
@login_obrigatorio
def ler_todas_notificacoes():
    with transacao() as cursor:
        cursor.execute(
            "UPDATE notificacoes SET lida=TRUE,lida_em=%s WHERE usuario_id=%s AND lida=FALSE",
            (agora(),g.usuario["id"])
        )
    return redirect(url_for("notificacoes"))


@app.get("/perfil.html")
@app.get("/perfil")
@login_obrigatorio
def perfil():
    with transacao() as cursor:
        cursor.execute(
            "SELECT nome,matricula,email,telefone,perfil FROM usuarios WHERE id=%s",
            (g.usuario["id"],)
        )
        usuario = cursor.fetchone()
    return render_template("perfil.html", usuario=usuario, perfis=PERFIS)


@app.post("/perfil/dados")
@login_obrigatorio
def salvar_perfil():
    nome = request.form.get("nome","").strip()
    telefone = request.form.get("telefone","").strip()
    if not 1 <= len(nome) <= 120 or len(telefone)>20:
        flash("Revise o nome e telefone.", "erro")
    else:
        with transacao() as cursor:
            cursor.execute("UPDATE usuarios SET nome=%s,telefone=%s WHERE id=%s",
                           (nome,telefone or None,g.usuario["id"]))
            cursor.execute("UPDATE motoristas SET nome=%s WHERE usuario_id=%s",(nome,g.usuario["id"]))
            auditar(cursor,g.usuario["id"],"perfil_atualizado")
        flash("Dados alterados com sucesso.", "sucesso")
    return redirect(url_for("perfil"))


@app.post("/perfil/senha")
@login_obrigatorio
@limiter.limit("5 per minute")
def alterar_senha():
    atual = request.form.get("senhaAtual","")
    nova = request.form.get("novaSenha","")
    confirmar = request.form.get("confirmarSenha","")
    if not atual or len(atual)>1024:
        erro = "Informe a senha atual."
    elif not senha_forte(nova):
        erro = "A nova senha deve atender a todos os requisitos."
    elif nova != confirmar:
        erro = "As senhas não coincidem."
    elif atual == nova:
        erro = "A nova senha deve ser diferente da atual."
    else:
        erro = None
    if not erro:
        with transacao() as cursor:
            cursor.execute("SELECT senha_hash FROM usuarios WHERE id=%s FOR UPDATE",(g.usuario["id"],))
            usuario = cursor.fetchone()
            if not usuario or not check_password_hash(usuario["senha_hash"],atual):
                erro = "Senha atual incorreta."
            else:
                cursor.execute("UPDATE usuarios SET senha_hash=%s WHERE id=%s",
                               (generate_password_hash(nova),g.usuario["id"]))
                cursor.execute("UPDATE tokens_recuperacao SET utilizado_em=%s WHERE usuario_id=%s AND utilizado_em IS NULL",(agora(),g.usuario["id"]))
                auditar(cursor,g.usuario["id"],"senha_alterada")
    if erro:
        flash(erro,"erro")
        return redirect(url_for("perfil"))
    session.clear()
    flash("Senha alterada. Entre novamente com a nova senha.","sucesso")
    return redirect(url_for("login"))


# =============================================================================
# MANUTENÇÃO E MOVIMENTAÇÕES
# =============================================================================

STATUS_MANUTENCAO = {
    "pendente": "Agendada", "em_andamento": "Em andamento",
    "concluida": "Concluída", "cancelada": "Cancelada",
}


def manutencao_conflitante(cursor, veiculo_id, inicio, fim, ignorar_id=0):
    # A previsão de fim é inclusiva; uma manutenção sem previsão bloqueia
    # a partir de sua data de início até sua conclusão ou cancelamento.
    cursor.execute(
        """SELECT id FROM manutencoes
           WHERE veiculo_id=%s AND id<>%s AND status IN ('pendente','em_andamento')
             AND data_inicio < %s
             AND (previsao_termino IS NULL OR DATE_ADD(previsao_termino,INTERVAL 1 DAY)>%s)
           LIMIT 1 FOR UPDATE""",
        (veiculo_id, ignorar_id, fim, inicio)
    )
    return cursor.fetchone() is not None


def reserva_conflita_manutencao(cursor, veiculo_id, inicio, fim):
    sql = """SELECT id FROM reservas WHERE veiculo_id=%s
             AND status IN ('pendente','aprovada') AND data_retorno > %s"""
    args = (veiculo_id, inicio)
    if fim is not None:
        sql += " AND data_saida < %s"
        args += (fim,)
    cursor.execute(sql+" LIMIT 1 FOR UPDATE", args)
    return cursor.fetchone() is not None


def intervalo_manutencao(form):
    try:
        veiculo_id = int(form.get("veiculo_id",""))
        inicio = date.fromisoformat(form.get("data_inicio",""))
        fim_txt = form.get("previsao_termino","")
        fim = date.fromisoformat(fim_txt) if fim_txt else None
        if veiculo_id <= 0 or not agora().date() <= inicio <= date(2100,12,31):
            raise ValueError
        if fim and (fim < inicio or fim > date(2100,12,31)):
            raise ValueError
    except (ValueError, TypeError):
        return None, "Informe um veículo e um período de manutenção válidos."
    tipo = form.get("tipo","")
    descricao = form.get("descricao","").strip()
    if tipo not in ("preventiva","corretiva") or not 1 <= len(descricao) <= 500:
        return None,"Informe o tipo e uma descrição de até 500 caracteres."
    return {"veiculo_id":veiculo_id,"inicio":inicio,"fim":fim,"tipo":tipo,"descricao":descricao},None


@app.route("/manutencao_veiculo.html", methods=["GET","POST"])
@app.route("/manutencao", methods=["GET","POST"])
@admin_obrigatorio
def manutencao():
    if request.method == "POST":
        d, erro = intervalo_manutencao(request.form)
        if not erro:
            with transacao() as cursor:
                cursor.execute("SELECT id,situacao FROM veiculos WHERE id=%s FOR UPDATE",(d["veiculo_id"],))
                v = cursor.fetchone()
                fim = d["fim"]+timedelta(days=1) if d["fim"] else date(9999,12,31)
                if not v or v["situacao"] != "disponivel":
                    erro = "Selecione um veículo disponível."
                elif manutencao_conflitante(cursor,v["id"],d["inicio"],fim):
                    erro = "Já existe manutenção nesse período."
                elif reserva_conflita_manutencao(cursor,v["id"],d["inicio"],None if not d["fim"] else fim):
                    erro = "Há reservas pendentes ou aprovadas nesse período. Resolva-as antes de agendar a manutenção."
                else:
                    cursor.execute(
                        """INSERT INTO manutencoes (veiculo_id,tipo,descricao,data_inicio,
                           previsao_termino,registrado_por,status)
                           VALUES (%s,%s,%s,%s,%s,%s,'pendente')""",
                        (v["id"],d["tipo"],d["descricao"],d["inicio"],d["fim"],g.usuario["id"])
                    )
                    auditar(cursor,g.usuario["id"],f"manutencao_criada:{cursor.lastrowid}")
        flash(erro or "Manutenção agendada com sucesso.", "erro" if erro else "sucesso")
        return redirect(url_for("manutencao"))
    filtro = request.args.get("status","")
    with transacao() as cursor:
        cursor.execute("SELECT id,placa,marca,modelo FROM veiculos WHERE situacao='disponivel' ORDER BY modelo")
        veiculos = cursor.fetchall()
        sql = """SELECT m.*,v.placa,v.marca,v.modelo FROM manutencoes m
                 JOIN veiculos v ON v.id=m.veiculo_id"""
        parametros = ()
        if filtro in STATUS_MANUTENCAO:
            sql += " WHERE m.status=%s"
            parametros = (filtro,)
        cursor.execute(sql+" ORDER BY (m.status='em_andamento') DESC,(m.status='pendente') DESC,m.data_inicio DESC",parametros)
        lista = cursor.fetchall()
    return render_template("manutencao_veiculo.html", manutencoes=lista, veiculos=veiculos,
                           status_nomes=STATUS_MANUTENCAO, filtro=filtro, hoje=agora().date())


@app.post("/manutencao/<int:manutencao_id>/situacao")
@admin_obrigatorio
def atualizar_manutencao(manutencao_id):
    acao = request.form.get("acao","")
    if acao not in ("iniciar","concluir","cancelar"):
        abort(400)
    with transacao() as cursor:
        cursor.execute("SELECT veiculo_id FROM manutencoes WHERE id=%s",(manutencao_id,))
        ids = cursor.fetchone()
        if not ids:
            abort(404)
        cursor.execute("SELECT id,situacao FROM veiculos WHERE id=%s FOR UPDATE",(ids["veiculo_id"],))
        v = cursor.fetchone()
        cursor.execute("SELECT * FROM manutencoes WHERE id=%s FOR UPDATE",(manutencao_id,))
        m = cursor.fetchone()
        hoje = agora().date()
        erro = None
        if acao == "iniciar":
            if m["status"] != "pendente" or m["data_inicio"] > hoje:
                erro = "A manutenção não pode ser iniciada antes da data prevista ou após o encerramento."
            elif v["situacao"] != "disponivel" or possui_movimentacao_aberta(cursor,"veiculo_id",v["id"]):
                erro = "Veículo indisponível ou com retirada não encerrada."
            elif reserva_conflita_manutencao(cursor,v["id"],agora(),None):
                # A condição operacional de manutenção bloqueia novas reservas
                # até a conclusão. Evite invalidar reservas já existentes.
                erro = "Há reservas futuras ou em andamento. Resolva-as antes de iniciar a manutenção."
            else:
                cursor.execute("UPDATE manutencoes SET status='em_andamento' WHERE id=%s",(manutencao_id,))
                cursor.execute("UPDATE veiculos SET situacao='manutencao' WHERE id=%s",(v["id"],))
        elif acao == "concluir":
            if m["status"] != "em_andamento":
                erro = "Somente manutenções em andamento podem ser concluídas."
            else:
                cursor.execute("UPDATE manutencoes SET status='concluida',data_termino=%s WHERE id=%s",(hoje,manutencao_id))
                cursor.execute("UPDATE veiculos SET situacao='disponivel' WHERE id=%s AND situacao='manutencao'",(v["id"],))
        elif m["status"] != "pendente":
            erro = "Somente manutenções agendadas podem ser canceladas. Conclua as que estiverem em andamento."
        else:
            cursor.execute("UPDATE manutencoes SET status='cancelada' WHERE id=%s",(manutencao_id,))
        if not erro:
            auditar(cursor,g.usuario["id"],f"manutencao_{acao}:{manutencao_id}")
        flash(erro or "Situação da manutenção atualizada.", "erro" if erro else "sucesso")
    return redirect(url_for("manutencao"))


@app.post("/reservas/<int:reserva_id>/movimentacao")
@aprovador_obrigatorio
def movimentar_veiculo(reserva_id):
    acao = request.form.get("acao","")
    observacoes = request.form.get("observacoes","").strip()
    if acao not in ("retirar","devolver"):
        abort(400)
    try:
        km = int(request.form.get("km",""))
        if not 0 <= km <= 4294967295 or len(observacoes)>500:
            raise ValueError
    except ValueError:
        flash("Informe uma quilometragem válida e observações de até 500 caracteres.","erro")
        return redirect(url_for("detalhes_reserva",reserva_id=reserva_id))
    with transacao() as cursor:
        cursor.execute("SELECT veiculo_id,motorista_id FROM reservas WHERE id=%s",(reserva_id,))
        ids = cursor.fetchone()
        if not ids:
            abort(404)
        cursor.execute("SELECT id,situacao FROM veiculos WHERE id=%s FOR UPDATE",(ids["veiculo_id"],))
        v = cursor.fetchone()
        cursor.execute("SELECT id,ativo FROM motoristas WHERE id=%s FOR UPDATE",(ids["motorista_id"],))
        m = cursor.fetchone()
        cursor.execute("SELECT * FROM reservas WHERE id=%s FOR UPDATE",(reserva_id,))
        r = cursor.fetchone()
        cursor.execute("SELECT * FROM movimentacoes_veiculos WHERE reserva_id=%s FOR UPDATE",(reserva_id,))
        mv = cursor.fetchone()
        momento = agora()
        erro = None
        if (r["veiculo_id"],r["motorista_id"]) != (ids["veiculo_id"],ids["motorista_id"]):
            erro = "A reserva foi alterada. Abra novamente os detalhes."
        elif r["status"] != "aprovada":
            erro = "A reserva precisa estar aprovada."
        elif acao=="retirar":
            if mv and mv["retirada_em"]:
                erro = "A retirada já foi registrada."
            elif not (r["data_saida"] <= momento < r["data_retorno"]):
                erro = "A retirada só pode ser registrada dentro do período da reserva."
            elif v["situacao"] != "disponivel" or not m["ativo"]:
                erro = "Veículo ou motorista indisponível."
            elif possui_movimentacao_aberta(cursor,"veiculo_id",v["id"]) or possui_movimentacao_aberta(cursor,"motorista_id",m["id"]):
                erro = "Veículo ou motorista possui outra retirada em aberto."
            elif manutencao_conflitante(cursor,v["id"],momento,r["data_retorno"]):
                erro = "Há manutenção durante o período da viagem."
            elif mv:
                cursor.execute(
                    """UPDATE movimentacoes_veiculos SET retirada_em=%s,km_retirada=%s,
                       observacoes=%s,registrado_por=%s WHERE id=%s""",
                    (momento,km,observacoes or None,g.usuario["id"],mv["id"])
                )
            else:
                cursor.execute(
                    """INSERT INTO movimentacoes_veiculos (reserva_id,retirada_em,km_retirada,
                       observacoes,registrado_por) VALUES (%s,%s,%s,%s,%s)""",
                    (reserva_id,momento,km,observacoes or None,g.usuario["id"])
                )
        elif not mv or not mv["retirada_em"] or mv["devolucao_em"]:
            erro = "Não existe uma retirada aberta para esta reserva."
        elif mv["km_retirada"] is None or km < mv["km_retirada"]:
            erro = "A quilometragem da devolução não pode ser menor que a da retirada."
        else:
            anterior = mv["observacoes"] or ""
            notas = anterior+("\nDevolução: "+observacoes if observacoes else "")
            if len(notas)>500:
                erro = "As observações da retirada e devolução devem somar até 500 caracteres."
            else:
                cursor.execute(
                    """UPDATE movimentacoes_veiculos SET devolucao_em=%s,km_devolucao=%s,
                       observacoes=%s,registrado_por=%s WHERE id=%s""",
                    (momento,km,notas or None,g.usuario["id"],mv["id"])
                )
        if not erro:
            rotulo = "Retirada" if acao=="retirar" else "Devolução"
            auditar(cursor,g.usuario["id"],f"reserva_{acao}:{reserva_id}")
            notificar(cursor,r["solicitante_id"],f"{rotulo} registrada para a reserva #{reserva_id}.",reserva_id,r["veiculo_id"])
        flash(erro or f"{rotulo} registrada com sucesso.", "erro" if erro else "sucesso")
    return redirect(url_for("detalhes_reserva",reserva_id=reserva_id))


# =============================================================================
# GERENCIAMENTO DE CONTAS APROVADAS
# =============================================================================

@app.route("/usuarios/<int:usuario_id>/editar", methods=["GET","POST"])
@admin_obrigatorio
def editar_usuario(usuario_id):
    if request.method == "POST":
        nome = request.form.get("nome","").strip()
        telefone = request.form.get("telefone","").strip()
        perfil = request.form.get("perfil","")
        ativo = request.form.get("ativo") == "on"
        erro = None
        if not (1<=len(nome)<=120 and len(telefone)<=20 and perfil in ("servidor","motorista","responsavel_aprovacao")):
            erro = "Revise os dados e selecione um perfil válido."
        else:
            with transacao() as cursor:
                cursor.execute("SELECT id,perfil,status_cadastro FROM usuarios WHERE id=%s FOR UPDATE",(usuario_id,))
                u = cursor.fetchone()
                if not u:
                    abort(404)
                if u["perfil"]=="admin" or u["status_cadastro"]!="aprovado":
                    abort(403)
                cursor.execute("SELECT id,ativo FROM motoristas WHERE usuario_id=%s FOR UPDATE",(usuario_id,))
                m = cursor.fetchone()
                desativar_motorista = perfil!="motorista" or not ativo
                if m and desativar_motorista and (
                    possui_reserva_ativa(cursor,"motorista_id",m["id"]) or possui_movimentacao_aberta(cursor,"motorista_id",m["id"])
                ):
                    erro = "O motorista possui reserva ou movimentação ativa."
                else:
                    cursor.execute("UPDATE usuarios SET nome=%s,telefone=%s,perfil=%s,ativo=%s WHERE id=%s",
                                   (nome,telefone or None,perfil,ativo,usuario_id))
                    if m:
                        cursor.execute("UPDATE motoristas SET nome=%s,ativo=%s WHERE id=%s",
                                       (nome,not desativar_motorista,m["id"]))
                    elif perfil=="motorista":
                        cursor.execute("INSERT INTO motoristas (nome,usuario_id,ativo) VALUES (%s,%s,%s)",
                                       (nome,usuario_id,ativo))
                    auditar(cursor,g.usuario["id"],f"usuario_editado:{usuario_id}")
        if not erro:
            flash("Conta atualizada com sucesso.","sucesso")
            return redirect(url_for("usuarios"))
        flash(erro,"erro")
    with transacao() as cursor:
        cursor.execute("SELECT id,nome,matricula,email,telefone,perfil,ativo,status_cadastro FROM usuarios WHERE id=%s",(usuario_id,))
        u = cursor.fetchone()
    if not u:
        abort(404)
    if u["perfil"]=="admin" or u["status_cadastro"]!="aprovado":
        abort(403)
    return render_template("editar_usuario.html",u=u,perfis=PERFIS)


# =============================================================================
# RELATÓRIOS
# =============================================================================

def periodo_relatorio():
    hoje = agora().date()
    inicio_padrao = hoje.replace(day=1)
    fim_padrao = inicio_padrao.replace(day=calendar.monthrange(hoje.year,hoje.month)[1])
    try:
        inicio = date.fromisoformat(request.args.get("inicio") or inicio_padrao.isoformat())
        fim = date.fromisoformat(request.args.get("fim") or fim_padrao.isoformat())
        if not (1900<=inicio.year<=fim.year<=2100 and inicio<=fim and (fim-inicio).days<=366):
            raise ValueError
    except ValueError:
        flash("Informe um intervalo válido de até 367 dias.","erro")
        inicio,fim=inicio_padrao,fim_padrao
    return inicio,fim


def dados_relatorio(inicio,fim):
    # A data de saída define o mês/intervalo do relatório.
    fim_exclusivo = fim+timedelta(days=1)
    with transacao() as cursor:
        cursor.execute(RESERVAS_QUERY+" WHERE r.data_saida >= %s AND r.data_saida < %s ORDER BY r.data_saida DESC,r.id DESC",
                       (inicio,fim_exclusivo))
        lista = cursor.fetchall()
        cursor.execute(
            """SELECT m.*,v.placa,v.marca,v.modelo FROM manutencoes m JOIN veiculos v ON v.id=m.veiculo_id
               WHERE m.data_inicio >= %s AND m.data_inicio < %s ORDER BY m.data_inicio DESC""",
            (inicio,fim_exclusivo)
        )
        manutencoes = cursor.fetchall()
    totais = {k:0 for k in STATUS_RESERVA}
    for r in lista:
        totais[r["status"]]+=1
    km=sum(r["km_devolucao"]-r["km_retirada"] for r in lista
           if r["devolucao_em"] and r["km_retirada"] is not None and r["km_devolucao"] is not None)
    return lista,manutencoes,totais,km


@app.get("/relatorios.html")
@app.get("/relatorios")
@admin_obrigatorio
def relatorios():
    inicio,fim=periodo_relatorio()
    lista,manutencoes,totais,km=dados_relatorio(inicio,fim)
    return render_template("relatorios.html",inicio=inicio,fim=fim,reservas=lista,manutencoes=manutencoes,
                           totais=totais,km=km,status_nomes=STATUS_RESERVA, status_manut=STATUS_MANUTENCAO)


def celula_csv(valor):
    texto = "" if valor is None else str(valor)
    # Evitar execução de fórmulas provenientes de campos de texto no Excel.
    if texto.lstrip().startswith(("=", "+", "-", "@")) or texto.startswith(("\t","\r","\n")):
        texto = "'"+texto
    return texto


@app.get("/relatorios/exportar")
@admin_obrigatorio
def exportar_relatorio():
    inicio,fim=periodo_relatorio()
    lista,manutencoes,_,_=dados_relatorio(inicio,fim)
    tipo=request.args.get("tipo","reservas")
    if tipo not in ("reservas","manutencoes"):
        abort(400)
    buffer=io.StringIO()
    writer=csv.writer(buffer,delimiter=";",lineterminator="\r\n")
    if tipo=="reservas":
        writer.writerow(["ID","Solicitante","Veículo","Placa","Motorista","Saída","Retorno","Destino","Status","Retirada real","Devolução real","KM retirada","KM devolução"])
        for r in lista:
            writer.writerow([celula_csv(x) for x in [r["id"],r["solicitante"],r["marca"]+" "+r["modelo"],r["placa"],r["motorista"],
                r["data_saida"],r["data_retorno"],r["destino"],STATUS_RESERVA[r["status"]],
                r["retirada_em"],r["devolucao_em"],r["km_retirada"],r["km_devolucao"]]])
    else:
        writer.writerow(["ID","Placa","Veículo","Tipo","Descrição","Início","Previsão","Término","Status"])
        for m in manutencoes:
            writer.writerow([celula_csv(x) for x in [m["id"],m["placa"],m["marca"]+" "+m["modelo"],m["tipo"],
                m["descricao"],m["data_inicio"],m["previsao_termino"],m["data_termino"],STATUS_MANUTENCAO[m["status"]]]])
    conteudo="\ufeff"+buffer.getvalue()
    return Response(conteudo,mimetype="text/csv",headers={
        "Content-Disposition":f'attachment; filename="{tipo}-{inicio.isoformat()}-{fim.isoformat()}.csv"'
    })


# =============================================================================
# RECUPERAÇÃO DE SENHA
# =============================================================================

def hash_codigo(usuario_id,codigo):
    # Vincula o código à conta e à chave secreta do servidor.
    return hmac.new(app.config["SECRET_KEY"].encode(),f"recuperacao:{usuario_id}:{codigo}".encode(),"sha256").hexdigest()


def gerar_codigo_recuperacao(cursor,usuario_id):
    # Chamador deve bloquear a linha do usuário antes de gerar.
    momento=agora()
    cursor.execute("UPDATE tokens_recuperacao SET utilizado_em=%s WHERE usuario_id=%s AND utilizado_em IS NULL",
                   (momento,usuario_id))
    for _ in range(20):
        codigo=f"{secrets.randbelow(1000000):06d}"
        digest=hash_codigo(usuario_id,codigo)
        cursor.execute("SELECT id FROM tokens_recuperacao WHERE token_hash=%s",(digest,))
        if not cursor.fetchone():
            cursor.execute(
                """INSERT INTO tokens_recuperacao (usuario_id,token_hash,expira_em,tentativas)
                   VALUES (%s,%s,%s,0)""",
                (usuario_id,digest,momento+timedelta(minutes=10))
            )
            return codigo
    raise RuntimeError("Não foi possível gerar um código único.")


def smtp_configurado():
    return bool(os.getenv("SMTP_HOST") and os.getenv("SMTP_FROM") and
                os.getenv("SMTP_USER") and os.getenv("SMTP_PASSWORD") and
                os.getenv("SMTP_SECURITY","starttls").lower() in ("ssl","starttls"))


def enviar_codigo_email(destinatario,codigo):
    mensagem=EmailMessage()
    mensagem["Subject"]="Recuperação de senha — Sistema de Reserva de Veículos"
    mensagem["From"]=os.environ["SMTP_FROM"]
    mensagem["To"]=destinatario
    mensagem.set_content(f"Seu código de recuperação é {codigo}. Ele expira em 10 minutos. Se você não solicitou a recuperação, ignore esta mensagem.")
    host=os.environ["SMTP_HOST"]
    modo=os.getenv("SMTP_SECURITY","starttls").lower()
    port=int(os.getenv("SMTP_PORT","465" if modo=="ssl" else "587"))
    contexto=ssl.create_default_context()
    if modo=="ssl":
        servidor=smtplib.SMTP_SSL(host,port,timeout=12,context=contexto)
    else:
        servidor=smtplib.SMTP(host,port,timeout=12)
    with servidor:
        if modo=="starttls":
            servidor.ehlo()
            servidor.starttls(context=contexto)
            servidor.ehlo()
        servidor.login(os.environ["SMTP_USER"],os.environ["SMTP_PASSWORD"])
        servidor.send_message(mensagem)


@app.route("/recuperar_senha.html", methods=["GET","POST"])
@app.route("/recuperar-senha", methods=["GET","POST"])
@limiter.limit("5 per minute", methods=["POST"])
def recuperar_senha():
    mensagem=None
    erro=None
    configurado=smtp_configurado()
    if request.method=="POST":
        email=request.form.get("email","").strip().lower()
        if not email_institucional(email):
            erro="Informe um e-mail institucional válido."
        elif not configurado:
            mensagem="O envio por e-mail não está configurado. Solicite um código ao administrador após a confirmação de sua identidade."
        else:
            codigo=None
            with transacao() as cursor:
                cursor.execute("SELECT id FROM usuarios WHERE email=%s AND ativo=TRUE AND status_cadastro='aprovado' FOR UPDATE",(email,))
                u=cursor.fetchone()
                if u:
                    # Evitar que solicitações repetidas invalidem imediatamente um código.
                    cursor.execute("SELECT id FROM tokens_recuperacao WHERE usuario_id=%s AND utilizado_em IS NULL AND expira_em>%s AND criado_em>%s LIMIT 1",
                                   (u["id"],agora(),agora()-timedelta(minutes=2)))
                    if not cursor.fetchone():
                        codigo=gerar_codigo_recuperacao(cursor,u["id"])
                        auditar(cursor,u["id"],"recuperacao_solicitada")
            if codigo:
                try:
                    enviar_codigo_email(email,codigo)
                except (OSError,smtplib.SMTPException,ValueError):
                    # Não registrar códigos, destinatários ou credenciais em logs.
                    app.logger.warning("Falha no envio de recuperação. Confira a configuração SMTP.")
            mensagem="Se houver uma conta apta e o serviço estiver disponível, você receberá instruções. Aguarde antes de solicitar novamente ou procure o administrador."
    return render_template("recuperar_senha.html",smtp_configurado=configurado,mensagem=mensagem,erro=erro)


@app.route("/usuarios/<int:usuario_id>/recuperacao", methods=["GET","POST"])
@admin_obrigatorio
@limiter.limit("5 per minute",methods=["POST"])
def recuperacao_administrativa(usuario_id):
    codigo=None
    with transacao() as cursor:
        sql="SELECT id,nome,email,ativo,status_cadastro FROM usuarios WHERE id=%s"
        if request.method=="POST":
            sql+=" FOR UPDATE"
        cursor.execute(sql,(usuario_id,))
        u=cursor.fetchone()
        if not u:
            abort(404)
        if not u["ativo"] or u["status_cadastro"]!="aprovado":
            flash("A recuperação está disponível para contas aprovadas e ativas.","erro")
            return redirect(url_for("usuarios"))
        if request.method=="POST":
            if request.form.get("identidade_confirmada")!="on":
                flash("Confirme a identidade do titular antes de gerar o código.","erro")
            else:
                codigo=gerar_codigo_recuperacao(cursor,u["id"])
                auditar(cursor,g.usuario["id"],f"recuperacao_admin:{u['id']}")
    # Código exibido apenas neste retorno POST autorizado, sem flash/cookie.
    return render_template("codigo_recuperacao_admin.html",u=u,codigo=codigo)


@app.route("/redefinir_senha.html", methods=["GET","POST"])
@app.route("/redefinir-senha", methods=["GET","POST"])
@limiter.limit("10 per minute",methods=["POST"])
def redefinir_senha():
    erro=None
    email=""
    if request.method=="POST":
        email=request.form.get("email","").strip().lower()
        codigo=request.form.get("codigo","").strip()
        nova=request.form.get("novaSenha","")
        confirmar=request.form.get("confirmarSenha","")
        if not email_institucional(email) or not re.fullmatch(r"[0-9]{6}",codigo):
            erro="Informe o e-mail institucional e um código de seis dígitos."
        elif not senha_forte(nova):
            erro="A nova senha deve atender aos requisitos."
        elif nova!=confirmar:
            erro="As senhas não coincidem."
        else:
            erro="Código inválido, expirado ou sem tentativas disponíveis."
            with transacao() as cursor:
                cursor.execute("SELECT id,senha_hash FROM usuarios WHERE email=%s AND ativo=TRUE AND status_cadastro='aprovado' FOR UPDATE",(email,))
                u=cursor.fetchone()
                if u:
                    cursor.execute(
                        """SELECT id,token_hash,expira_em,tentativas FROM tokens_recuperacao
                           WHERE usuario_id=%s AND utilizado_em IS NULL ORDER BY id DESC LIMIT 1 FOR UPDATE""",
                        (u["id"],)
                    )
                    t=cursor.fetchone()
                    if t and t["expira_em"]>agora() and t["tentativas"]<5:
                        if hmac.compare_digest(t["token_hash"],hash_codigo(u["id"],codigo)):
                            if check_password_hash(u["senha_hash"],nova):
                                erro="Escolha uma senha diferente da senha atual."
                            else:
                                cursor.execute("UPDATE usuarios SET senha_hash=%s WHERE id=%s",
                                               (generate_password_hash(nova),u["id"]))
                                cursor.execute("UPDATE tokens_recuperacao SET utilizado_em=%s WHERE usuario_id=%s AND utilizado_em IS NULL",
                                               (agora(),u["id"]))
                                auditar(cursor,u["id"],"senha_recuperada")
                                erro=None
                        else:
                            tentativas=t["tentativas"]+1
                            cursor.execute("UPDATE tokens_recuperacao SET tentativas=%s,utilizado_em=%s WHERE id=%s",
                                           (tentativas,agora() if tentativas>=5 else None,t["id"]))
            if not erro:
                session.clear()
                flash("Senha redefinida. Faça login com a nova senha.","sucesso")
                return redirect(url_for("login"))
    return render_template("redefinir_senha.html",erro=erro,email=email)


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(429)
def erro_http(erro):
    mensagens={400:"Não foi possível validar a solicitação. Retorne à página e tente novamente.",
               403:"Você não tem permissão para acessar esta área.",
               404:"A página ou registro solicitado não foi encontrado.",
               429:"Muitas tentativas. Aguarde antes de tentar novamente."}
    return render_template("erro_integrado.html",codigo=erro.code,
                           mensagem=mensagens.get(erro.code,"Não foi possível concluir.")),erro.code


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
