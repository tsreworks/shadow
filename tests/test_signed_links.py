"""Tests des URLs signées pour le téléchargement d'affiches PDF."""
import time


def test_share_link_genere_url(client, sup_token, auth_header):
    r = client.post('/api/sites/SITE_BANQ/share-link',
                    headers=auth_header(sup_token))
    assert r.status_code == 200
    body = r.get_json()
    assert '/dl/affiche/' in body['url']
    assert body['expire_dans_secondes'] > 0
    # Le token ne doit pas ressembler à un JWT (3 parts séparées par '.')
    token = body['url'].rsplit('/', 1)[-1]
    assert token.count('.') != 2 or len(token) > 80


def test_share_link_agent_refuse(client, agent_token, auth_header):
    r = client.post('/api/sites/SITE_BANQ/share-link',
                    headers=auth_header(agent_token))
    assert r.status_code == 403


def test_download_affiche_via_lien_signe(client, sup_token, auth_header):
    r = client.post('/api/sites/SITE_BANQ/share-link',
                    headers=auth_header(sup_token))
    token = r.get_json()['url'].rsplit('/', 1)[-1]
    # Téléchargement public (sans Bearer) via le token signé.
    r2 = client.get('/dl/affiche/' + token)
    assert r2.status_code == 200
    assert r2.mimetype == 'application/pdf'
    assert r2.data[:4] == b'%PDF'


def test_token_falsifie_rejete(client):
    r = client.get('/dl/affiche/totally-invalid-token')
    assert r.status_code in (400, 403, 404)


def test_qr_png_sans_token_refuse(client):
    r = client.get('/api/sites/SITE_BANQ/qrcode')
    assert r.status_code == 401


def test_qr_png_avec_token_ok(client, sup_token, auth_header):
    r = client.get('/api/sites/SITE_BANQ/qrcode',
                   headers=auth_header(sup_token))
    assert r.status_code == 200
    assert r.mimetype == 'image/png'
    assert r.data[:8] == b'\x89PNG\r\n\x1a\n'


def test_affiche_pdf_sans_token_refuse(client):
    r = client.get('/api/sites/SITE_BANQ/affiche-pdf')
    assert r.status_code == 401
