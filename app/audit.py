"""監査の記録。"""


def record_key_read(conn, user, cert, result):
    conn.execute(
        "INSERT INTO audit_log (actor, action, cert_id, result) VALUES (%s, 'key_read', %s, %s)",
        (user["username"], cert["id"], result),
    )
