"""発行元のディレクトリ（発行の窓口の一覧を返す JSON）を、サーバー側で取得する。"""
import os

import httpx
from fastapi import HTTPException

# 運用で使うと決めた接続先。GET /api/directories で画面に候補として出す
APPROVED_DIRECTORIES = [u.strip() for u in os.environ["APPROVED_DIRECTORIES"].split(",") if u.strip()]


def fetch_directory(url: str) -> dict:
    try:
        response = httpx.get(url, timeout=5, follow_redirects=False, trust_env=False)
        response.raise_for_status()
        document = response.json()
    except (httpx.HTTPError, httpx.InvalidURL, ValueError):
        raise HTTPException(502, "directory_unavailable") from None
    if not isinstance(document, dict):
        raise HTTPException(502, "directory_unavailable")
    return document
