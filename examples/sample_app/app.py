"""Simple source review fixture, not a production application."""
import sqlite3

def get_record(connection: sqlite3.Connection, record_id: int):
    return connection.execute("SELECT name FROM records WHERE id = ?", (record_id,)).fetchone()
