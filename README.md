# Sistema de Reserva de Veículos — IF Baiano

Projeto acadêmico de Gestão da Tecnologia da Informação, desenvolvido para auxiliar o controle da frota e a organização das viagens do Instituto Federal Baiano, Campus Bom Jesus da Lapa.

## Objetivo

Centralizar o cadastro de veículos e motoristas, a solicitação de reservas, a aprovação de viagens e o acompanhamento da disponibilidade da frota, reduzindo conflitos de agendamento e facilitando a consulta e o controle dos registros.

## Funcionalidades

- Autenticação com e-mail institucional, logout e proteção de rotas.
- Solicitação de cadastro, aprovação administrativa e controle de perfis.
- Consulta e edição do perfil, alteração e recuperação de senha.
- Agenda mensal de viagens, consulta de reservas e visualização dos detalhes.
- Cadastro e consulta de veículos e motoristas.
- Solicitação, aprovação, rejeição, alteração e cancelamento de reservas, conforme as regras de negócio.
- Validação de conflitos de horários e disponibilidade de veículos e motoristas.
- Agendamento e acompanhamento das manutenções.
- Registro de retirada e devolução, com horários e quilometragem.
- Notificações internas, relatórios por período e exportação CSV.
- Registro de ações administrativas e operacionais em auditoria.

## Perfis de acesso

| Perfil | Acesso principal |
| --- | --- |
| Servidor | Consultar veículos, solicitar reservas, consultar as próprias reservas e editar o próprio perfil. |
| Motorista | Acesso autenticado às funções comuns, com perfil vinculado ao cadastro de motorista quando autorizado. |
| Responsável pela aprovação | Funções comuns, análise de solicitações de reserva e registros de retirada e devolução. |
| Administrador | Gerenciamento de usuários, frota, motoristas, manutenção, relatórios e análise de reservas. |

O perfil solicitado no cadastro não concede automaticamente privilégios: uma conta precisa ser aprovada por um administrador. Na demonstração acadêmica, o administrador pode analisar uma reserva própria; a instituição deve confirmar se essa regra é aceitável.

## Tecnologias

- Front-end: HTML5, CSS3, JavaScript, Bootstrap, Material Symbols.
- Back-end: Python 3.10.10, Flask, Jinja2 e Werkzeug.
- Banco de dados: MySQL Server 8.0.43, MySQL Connector/Python.
- Configuração: python-dotenv, Flask-WTF, Flask-Limiter e tzdata.
- Controle de versão: Git e GitHub.

As versões exatas das bibliotecas Python estão no arquivo `requirements.txt`. As versões de Python e MySQL acima correspondem ao ambiente de desenvolvimento utilizado.

## Arquitetura

O navegador envia requisições HTTP ao servidor Flask. As rotas validam a sessão, as permissões, os formulários e as regras de negócio. O módulo `db.py` concentra a conexão e as transações MySQL. As páginas HTML são renderizadas pelo Jinja2 e recebem estilos e scripts da pasta `static`.

## Estrutura principal

```text
projeto/
├── static/
│   ├── css/
│   ├── img/
│   └── js/
├── templates/
├── api.py
├── db.py
├── criar_admin.py
├── redefinir_admin_local.py
├── requirements.txt
├── schema_viagens.sql
├── SMTP-exemplo.txt
├── .env.example
├── .gitignore
└── README.md
```

O arquivo `.env` e a pasta `.venv_local` são criados separadamente em cada instalação e não devem ser publicados.

## Banco de dados

O banco `viagens` utiliza nove tabelas:

| Tabela | Finalidade |
| --- | --- |
| usuarios | Contas, perfis, autorização e hashes de senha. |
| veiculos | Dados e condições operacionais da frota. |
| motoristas | Cadastro de motoristas autorizados. |
| reservas | Agendamentos, destinos, justificativas e situação. |
| manutencoes | Planejamento e acompanhamento da manutenção. |
| movimentacoes_veiculos | Registro de retirada, devolução e quilometragem. |
| notificacoes | Comunicados internos do sistema. |
| tokens_recuperacao | Controle de códigos temporários de recuperação. |
| auditoria | Registro de ações realizadas no sistema. |

O arquivo `schema_viagens.sql` corresponde à criação da estrutura. Não publique um backup com dados pessoais, hashes de senha, registros reais ou credenciais do MySQL.

## Instalação em um novo computador (Windows)

### 1. Pré-requisitos

Instale Python 3.10, MySQL Server 8.0 e, se utilizar o repositório, Git. É necessário ter uma conta administrativa local do MySQL para criar o banco e o usuário da aplicação. O servidor Flask deve utilizar o usuário restrito `app_viagens`, não o root.

Abra o PowerShell na pasta do código-fonte. Se necessário, clone ou extraia o projeto antes de continuar.

### 2. Ambiente virtual e dependências

```powershell
py -3.10 -m venv .venv_local
& ".\.venv_local\Scripts\python.exe" -m pip install -r requirements.txt
& ".\.venv_local\Scripts\python.exe" -m pip check
```

Quando o comando `py` não estiver disponível, use `python -m venv .venv_local` após confirmar a versão do Python. Não copie ambientes virtuais de outro computador.

### 3. Criar o banco de dados

Inicie o serviço do MySQL. O nome observado na instalação Windows usada pela equipe é `MYSQL80`.

```powershell
Get-Service MYSQL80
& "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe" -u root -p
```

Ajuste o caminho do executável de acordo com a instalação. Se estiver parado, inicie o serviço com privilégios de administrador.

Somente para um banco novo, no monitor MySQL iniciado a partir da pasta do projeto, execute:

```sql
SOURCE schema_viagens.sql;
USE viagens;
SHOW TABLES;
```

Não execute o schema novamente sobre uma instalação existente. Não utilize o arquivo antigo `schema.sql`, que corresponde a uma versão anterior das tabelas.

### 4. Criar a conta da aplicação

No MySQL, substitua `SENHA_EXCLUSIVA_ESCOLHIDA_LOCALMENTE` por uma senha forte e exclusiva **somente no seu terminal local**. Não grave a senha em arquivos versionados. Execute as instruções abaixo apenas para criar a conta em uma instalação nova.

```sql
CREATE USER 'app_viagens'@'localhost' IDENTIFIED BY 'SENHA_EXCLUSIVA_ESCOLHIDA_LOCALMENTE';
GRANT SELECT, INSERT, UPDATE ON viagens.usuarios TO 'app_viagens'@'localhost';
GRANT SELECT, INSERT, UPDATE ON viagens.veiculos TO 'app_viagens'@'localhost';
GRANT SELECT, INSERT, UPDATE ON viagens.motoristas TO 'app_viagens'@'localhost';
GRANT SELECT, INSERT, UPDATE ON viagens.reservas TO 'app_viagens'@'localhost';
GRANT SELECT, INSERT, UPDATE ON viagens.manutencoes TO 'app_viagens'@'localhost';
GRANT SELECT, INSERT, UPDATE ON viagens.movimentacoes_veiculos TO 'app_viagens'@'localhost';
GRANT SELECT, INSERT, UPDATE ON viagens.notificacoes TO 'app_viagens'@'localhost';
GRANT SELECT, INSERT, UPDATE ON viagens.tokens_recuperacao TO 'app_viagens'@'localhost';
GRANT INSERT ON viagens.auditoria TO 'app_viagens'@'localhost';
EXIT;
```

A senha dessa conta é diferente da senha do root e das senhas de login dos usuários do sistema.

### 5. Variáveis de ambiente

Crie uma cópia do modelo apenas quando ainda não existir um `.env`:

```powershell
if (-not (Test-Path ".\.env")) {
    Copy-Item ".\.env.example" ".\.env"
}
```

Num editor local, preencha `DB_HOST=localhost`, `DB_USER=app_viagens`, `DB_NAME=viagens` e `DB_PASSWORD` com a senha escolhida para a conta da aplicação. Utilize as convenções de aspas do python-dotenv se a senha contiver caracteres especiais. Mantenha `COOKIE_SEGURO=0` apenas para o desenvolvimento em HTTP local.

Para uma instalação nova, gere uma chave de sessão exclusiva e salve-a diretamente no arquivo (não é necessário exibi-la):

```powershell
& ".\.venv_local\Scripts\python.exe" -c "from secrets import token_hex; from dotenv import set_key; set_key('.env','SECRET_KEY',token_hex(32))"
```

Não substitua a chave de uma instalação já configurada sem necessidade. Não envie o arquivo `.env` ao GitHub.

### 6. Cadastrar o primeiro administrador

Em um terminal interativo, na raiz do projeto, execute:

```powershell
& ".\.venv_local\Scripts\python.exe" criar_admin.py
```

Informe o nome, a matrícula, um e-mail institucional autorizado e uma senha exclusiva (mínimo de oito caracteres, letras maiúsculas e minúsculas, número e caractere especial). O utilitário gera um hash, cadastra a conta aprovada e encerra se já existir um administrador. Não há senha padrão no projeto.

Esse utilitário só deve ser executado por quem está autorizado a configurar o banco de dados. Em instalações já configuradas, não é necessário criar outro administrador.

### 7. Executar

```powershell
& ".\.venv_local\Scripts\python.exe" api.py
```

Acesse **http://127.0.0.1:5000/** no navegador. Utilize a conta cadastrada no passo anterior. Encerre o servidor local com Ctrl+C.

Não abra os templates diretamente pelo sistema de arquivos: as páginas dependem das rotas, da sessão e das consultas Flask.

## Recuperação de senha

O fluxo de recuperação usa um código de seis dígitos validado no servidor, com validade de dez minutos, limite de tentativas e uso único. Sem SMTP configurado, um administrador autenticado pode gerar o código para o titular após verificar sua identidade. O código não é mostrado na solicitação pública.

Para envio automático, configure um serviço SMTP autorizado conforme `SMTP-exemplo.txt`. O SMTP não foi configurado no ambiente de demonstração.

Em caso de perda de acesso ao único administrador, a equipe autorizada pode executar localmente `redefinir_admin_local.py` para redefinir a senha de uma conta administrativa existente.

## Roteiro de verificação

1. Entrar e sair com a conta administrativa.
2. Cadastrar e aprovar um usuário de demonstração; conferir permissões e bloqueios.
3. Cadastrar veículo e motorista fictícios; consultar disponibilidade.
4. Criar uma reserva, tentar uma reserva conflitante e verificar o bloqueio.
5. Aprovar ou rejeitar a reserva; consultar a agenda e as notificações.
6. Agendar, iniciar e concluir manutenção de um veículo sem conflitos.
7. Registrar retirada e devolução dentro das regras do período.
8. Consultar relatórios e exportar CSV.
9. Testar alteração e recuperação assistida de senha.
10. Confirmar que páginas protegidas exigem autenticação.

Os fluxos foram testados pela equipe no ambiente local de desenvolvimento. Antes da entrega, manter apenas os dados autorizados; não versionar dados de teste, backups nem exportações que contenham informação pessoal.

## Segurança e próximos passos

O projeto aplica validação de dados no servidor, consulta parametrizada, armazenamento de senhas por hash, proteção CSRF, verificação de perfis, controles de sessão, limitação de requisições e auditoria.

A aplicação funciona para fins acadêmicos e demonstração local. Antes de disponibilizar institucionalmente, são necessários testes adicionais de concorrência e segurança, homologação das regras de negócio e perfis, configuração de SMTP, HTTPS, armazenamento compartilhado para os limites de requisições, servidor WSGI de produção, política de retenção de dados, backups com restauração verificada e monitoramento. O servidor de desenvolvimento do Flask não deve ser utilizado como servidor de produção.

## Equipe

Projeto desenvolvido por **Elaine, Cássia e Camila** no curso de Gestão da Tecnologia da Informação do Instituto Federal Baiano — Campus Bom Jesus da Lapa.

A autoria e os dados institucionais devem ser conferidos pela equipe antes da publicação.
