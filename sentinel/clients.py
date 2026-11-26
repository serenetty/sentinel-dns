"""Elasticsearch and PostgreSQL connections."""

from __future__ import annotations

import psycopg
from elasticsearch import Elasticsearch
from psycopg.rows import dict_row

from sentinel.config import Settings, get_settings


def es_client(settings: Settings | None = None) -> Elasticsearch:
    s = settings or get_settings()
    return Elasticsearch(s.es_url, basic_auth=(s.es_user, s.es_password), request_timeout=30)


def pg_connect(settings: Settings | None = None) -> psycopg.Connection:
    s = settings or get_settings()
    return psycopg.connect(s.pg_dsn, row_factory=dict_row, autocommit=True)
