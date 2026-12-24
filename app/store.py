"""PostgreSQL への接続。with を抜けるとコミットし、例外なら取り消す。"""
import os

import psycopg
from psycopg.rows import dict_row


def connect():
    return psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row, connect_timeout=5)
