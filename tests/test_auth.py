"""Tests authentification, rate-limit login, en-têtes de sécurité."""
import app as app_module


def test_login_superviseur_ok(client):
    r = client.post('/api/auth/login',
                    json={'email': 'superviseur@securite.ci', 'password': 'super123'})
    assert r.status_code == 200
    body = r.get_json()
    assert body['user']['role'] == 'superviseur'
    assert isinstance(body['token'], str) and len(body['token']) > 20


def test_login_email_insensible_casse(client):
    r = client.post('/api/auth/login',
                    json={'email': 'SUPERVISEUR@SECURITE.CI', 'password': 'super123'})
    assert r.status_code == 200


def test_login_mauvais_mot_de_passe(client):
    r = client.post('/api/auth/login',
                    json={'email': 'superviseur@securite.ci', 'password': 'wrong'})
    assert r.status_code == 401


def test_login_champs_manquants(client):
    r = client.post('/api/auth/login', json={'email': 'x@y.z'})
    assert r.status_code == 400


def test_login_rate_limit(client):
    # 5 tentatives autorisées dans la fenêtre, la 6e doit être bloquée.
    for _ in range(5):
        client.post('/api/auth/login',
                    json={'email': 'inconnu@x.y', 'password': 'wrong'})
    r = client.post('/api/auth/login',
                    json={'email': 'inconnu@x.y', 'password': 'wrong'})
    assert r.status_code == 429
    assert r.headers.get('Retry-After') is not None


def test_me_requires_token(client):
    assert client.get('/api/auth/me').status_code == 401


def test_me_with_token(client, sup_token, auth_header):
    r = client.get('/api/auth/me', headers=auth_header(sup_token))
    assert r.status_code == 200
    assert r.get_json()['email'] == 'superviseur@securite.ci'


def test_token_invalide_rejete(client, auth_header):
    r = client.get('/api/auth/me', headers=auth_header('not.a.jwt'))
    assert r.status_code == 401


def test_entetes_securite_presentes(client):
    r = client.get('/')
    assert 'Content-Security-Policy' in r.headers
    assert r.headers['X-Content-Type-Options'] == 'nosniff'
    assert r.headers['X-Frame-Options'] == 'DENY'
    assert 'Referrer-Policy' in r.headers
    csp = r.headers['Content-Security-Policy']
    assert "frame-ancestors 'none'" in csp
    assert 'unpkg.com' in csp  # html5-qrcode autorisé
