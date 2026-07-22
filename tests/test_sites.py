"""Tests CRUD sites, contrôle d'accès, assignation agents."""


def test_superviseur_voit_tous_les_sites(client, sup_token, auth_header):
    r = client.get('/api/sites', headers=auth_header(sup_token))
    assert r.status_code == 200
    assert len(r.get_json()) >= 3


def test_agent_voit_uniquement_ses_sites(client, agent_token, auth_header):
    r = client.get('/api/sites', headers=auth_header(agent_token))
    assert r.status_code == 200
    body = r.get_json()
    # kone (AGT001) est assigné uniquement à SITE_BANQ dans les données de démo.
    assert [s['id'] for s in body] == ['SITE_BANQ']


def test_create_site_succes(client, sup_token, auth_header):
    payload = {
        'nom': 'Test Site', 'adresse': 'Rue Test',
        'latitude': 5.35, 'longitude': -4.00,
        'rayon_metres': 80, 'heure_debut': '08:00', 'heure_fin': '17:00',
        'agents_assignes': ['AGT002'],
    }
    r = client.post('/api/sites', json=payload, headers=auth_header(sup_token))
    assert r.status_code == 201
    body = r.get_json()
    assert body['id'].startswith('SITE_')
    assert 'AGT002' in body['agents_assignes']


def test_create_site_agent_interdit(client, agent_token, auth_header):
    r = client.post('/api/sites',
                    json={'nom': 'X', 'latitude': 0, 'longitude': 0, 'rayon_metres': 50},
                    headers=auth_header(agent_token))
    assert r.status_code == 403


def test_create_site_validation_lat(client, sup_token, auth_header):
    r = client.post('/api/sites',
                    json={'nom': 'X', 'latitude': 999, 'longitude': 0, 'rayon_metres': 50},
                    headers=auth_header(sup_token))
    assert r.status_code == 400


def test_create_site_validation_rayon(client, sup_token, auth_header):
    r = client.post('/api/sites',
                    json={'nom': 'X', 'latitude': 0, 'longitude': 0, 'rayon_metres': 9},
                    headers=auth_header(sup_token))
    assert r.status_code == 400


def test_update_site_rayon(client, sup_token, auth_header):
    r = client.put('/api/sites/SITE_BANQ', json={'rayon_metres': 250},
                   headers=auth_header(sup_token))
    assert r.status_code == 200
    assert r.get_json()['rayon_metres'] == 250


def test_set_site_agents_remplace_liste(client, sup_token, auth_header):
    r = client.put('/api/sites/SITE_BANQ/agents',
                   json={'agents_assignes': ['AGT003']},
                   headers=auth_header(sup_token))
    assert r.status_code == 200
    assert r.get_json()['agents_assignes'] == ['AGT003']
    # Restaure pour les autres tests.
    client.put('/api/sites/SITE_BANQ/agents',
               json={'agents_assignes': ['AGT001', 'AGT002']},
               headers=auth_header(sup_token))


def test_update_site_inexistant(client, sup_token, auth_header):
    r = client.put('/api/sites/SITE_NOPE', json={'rayon_metres': 100},
                   headers=auth_header(sup_token))
    assert r.status_code == 404


# ─────────────── RONDES (points de passage) ───────────────

def test_create_site_avec_rondes(client, sup_token, auth_header):
    payload = {
        'nom': 'Site Rondes', 'latitude': 5.35, 'longitude': -4.00,
        'rayon_metres': 80,
        'rondes': [
            {'nom': 'Point A', 'ordre': 1, 'delai_min_minutes': 5, 'delai_max_minutes': 30},
            {'nom': 'Point B', 'ordre': 2, 'delai_min_minutes': 10},
        ],
    }
    r = client.post('/api/sites', json=payload, headers=auth_header(sup_token))
    assert r.status_code == 201, r.get_json()
    rondes = r.get_json()['rondes']
    assert len(rondes) == 2
    # Le jeton ne doit jamais fuiter dans la réponse JSON.
    assert all('token' not in rd for rd in rondes)
    assert rondes[0]['nom'] == 'Point A'
    assert rondes[0]['qr_url'].endswith('/qrcode')


def test_create_site_ronde_sans_nom_refuse(client, sup_token, auth_header):
    r = client.post('/api/sites',
                    json={'nom': 'X', 'latitude': 0, 'longitude': 0, 'rayon_metres': 50,
                          'rondes': [{'ordre': 1}]},
                    headers=auth_header(sup_token))
    assert r.status_code == 400


def test_create_site_ronde_delais_incoherents_refuse(client, sup_token, auth_header):
    r = client.post('/api/sites',
                    json={'nom': 'X', 'latitude': 0, 'longitude': 0, 'rayon_metres': 50,
                          'rondes': [{'nom': 'P', 'delai_min_minutes': 30,
                                      'delai_max_minutes': 10}]},
                    headers=auth_header(sup_token))
    assert r.status_code == 400


def test_update_site_synchronise_rondes(client, sup_token, auth_header):
    # Création avec deux rondes.
    r = client.post('/api/sites',
                    json={'nom': 'Sync', 'latitude': 5.35, 'longitude': -4.0,
                          'rayon_metres': 80,
                          'rondes': [{'nom': 'A', 'ordre': 1}, {'nom': 'B', 'ordre': 2}]},
                    headers=auth_header(sup_token))
    site = r.get_json()
    a_id = site['rondes'][0]['id']
    # Mise à jour : on garde/renomme A, on supprime B, on ajoute C.
    r = client.put(f"/api/sites/{site['id']}",
                   json={'rondes': [{'id': a_id, 'nom': 'A modifié', 'ordre': 1},
                                    {'nom': 'C', 'ordre': 2}]},
                   headers=auth_header(sup_token))
    assert r.status_code == 200
    rondes = r.get_json()['rondes']
    assert len(rondes) == 2
    noms = {rd['nom'] for rd in rondes}
    assert noms == {'A modifié', 'C'}
    # L'id conservé doit rester stable (mise à jour, pas recréation).
    assert any(rd['id'] == a_id for rd in rondes)


def test_ronde_qrcode_telechargeable(client, sup_token, auth_header):
    r = client.post('/api/sites',
                    json={'nom': 'QR', 'latitude': 5.35, 'longitude': -4.0,
                          'rayon_metres': 80, 'rondes': [{'nom': 'P', 'ordre': 1}]},
                    headers=auth_header(sup_token))
    ronde_id = r.get_json()['rondes'][0]['id']
    r = client.get(f'/api/rondes/{ronde_id}/qrcode', headers=auth_header(sup_token))
    assert r.status_code == 200
    assert r.mimetype == 'image/png'


def test_ronde_qrcode_inexistante(client, sup_token, auth_header):
    r = client.get('/api/rondes/RONDE_NOPE/qrcode', headers=auth_header(sup_token))
    assert r.status_code == 404
