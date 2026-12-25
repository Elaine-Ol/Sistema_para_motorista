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


