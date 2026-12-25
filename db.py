import os

from contextlib import contextmanager
from pathlib import Path
from dotenv import load_dotenv
from mysql.connector.pooling import MySQLConnectionPool


# CARREGAR VARIÁVEIS DE AMBIENTE
load_dotenv(
    Path(__file__).resolve().parent / ".env",
    interpolate=False
)


# POOL DE CONEXÕES
_pool = None


@contextmanager
def transacao():

    global _pool

    # CRIAR POOL DE CONEXÕES
    if _pool is None:

        _pool = MySQLConnectionPool(
            pool_name="viagens",
            pool_size=5,

            host=os.environ["DB_HOST"],
            user=os.environ["DB_USER"],
            password=os.environ["DB_PASSWORD"],
            database=os.environ["DB_NAME"],

            port=3306,
            use_pure=True,
            connection_timeout=10,
            autocommit=False,
            charset="utf8mb4"
        )

    # OBTER CONEXÃO
    conexao = _pool.get_connection()

    try:

        cursor = conexao.cursor(dictionary=True)

        try:

            yield cursor

            conexao.commit()

        except Exception:

            conexao.rollback()

            raise

        finally:

            cursor.close()

    finally:

        conexao.close()