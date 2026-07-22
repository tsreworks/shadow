"""Fixtures pytest pour la suite SecurePresence.

Force une base SQLite isolée et une SECRET_KEY déterministe AVANT
l'import de `app`, puis fournit un client Flask et des helpers de login.
"""
import os
import sys
import tempfile
import pathlib

# Variables d'environnement avant import de l'application
_TMP_DB = tempfile.NamedTemporaryFile(suffix='.db', delete=False)
_TMP_DB.close()
os.environ['SECUREPRESENCE_SECRET_KEY'] = 'test-key-deterministic-do-not-use-prod-0123456789'
os.environ['SECUREPRESENCE_DB_URI'] = 'sqlite:///' + _TMP_DB.name
os.environ['SECUREPRESENCE_LOGIN_RATE'] = '5'
os.environ['SECUREPRESENCE_LOGIN_WINDOW'] = '60'
# Injecte les données de démonstration (agents/sites) attendues par les tests.
os.environ['SECUREPRESENCE_SEED_DEMO'] = '1'

# Permet `import app` depuis tests/
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402
import app as app_module  # noqa: E402


@pytest.fixture()
def client():
    app_module.app.config['TESTING'] = True
    app_module._reset_rate_limits()
    with app_module.app.test_client() as c:
        yield c


def _login(client, email, password):
    r = client.post('/api/auth/login', json={'email': email, 'password': password})
    assert r.status_code == 200, r.get_json()
    return r.get_json()['token']


@pytest.fixture()
def sup_token(client):
    return _login(client, 'superviseur@securite.ci', 'super123')


@pytest.fixture()
def agent_token(client):
    return _login(client, 'kone@securite.ci', 'agent123')


@pytest.fixture()
def auth_header():
    def _make(token):
        return {'Authorization': 'Bearer ' + token}
    return _make
