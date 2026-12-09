"""Vérifications locales sans réseau du schéma commun."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"supervision"))
import server

class DbTest(unittest.TestCase):
    def test_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(server,'DB',Path(tmp)/'events.db'):
                server.init_db()
                import sqlite3
                with sqlite3.connect(server.DB) as con:
                    names=[r[1] for r in con.execute('PRAGMA table_info(events)')]
                self.assertEqual(names,['id','received_at','device','mode','scenario','event','verdict'])
if __name__=='__main__':unittest.main()
