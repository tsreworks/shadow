"""Tests pointage : assignation, validation GPS, alertes."""

# Coordonnées de référence du SITE_BANQ : 5.3484, -4.0024 (rayon 100m par défaut).
SITE_BANQ_LAT = 5.3484
SITE_BANQ_LON = -4.0024


def test_pointage_agent_non_assigne_refuse(client, auth_header):
    # AGT003 (Diallo) est assigné à SITE_PORT, pas à SITE_BANQ.
    r = client.post('/api/auth/login',
                    json={'email': 'diallo@securite.ci', 'password': 'agent123'})
    token = r.get_json()['token']
    r = client.post('/api/pointage',
                    json={'site_id': 'SITE_BANQ',
                          'latitude': SITE_BANQ_LAT, 'longitude': SITE_BANQ_LON},
                    headers=auth_header(token))
    assert r.status_code == 403
    assert 'assigné' in r.get_json()['error'].lower()


def test_pointage_gps_valide(client, agent_token, auth_header):
    r = client.post('/api/pointage',
                    json={'site_id': 'SITE_BANQ',
                          'latitude': SITE_BANQ_LAT, 'longitude': SITE_BANQ_LON},
                    headers=auth_header(agent_token))
    assert r.status_code == 200
    body = r.get_json()
    assert body['gps']['valide'] is True
    # Le statut figure dans le sous-objet `pointage` (cf. Pointage.to_dict)
    # et utilise la convention métier `a_l_heure` / `retard`.
    assert body['pointage']['statut'] in ('a_l_heure', 'retard')


def test_pointage_gps_hors_zone(client, agent_token, auth_header):
    # ~10 km de décalage en latitude.
    r = client.post('/api/pointage',
                    json={'site_id': 'SITE_BANQ',
                          'latitude': SITE_BANQ_LAT + 0.1, 'longitude': SITE_BANQ_LON},
                    headers=auth_header(agent_token))
    assert r.status_code == 400
    body = r.get_json()
    assert body['gps']['valide'] is False
    assert body['gps']['distance_metres'] > body['gps']['rayon_autorise']


def test_pointage_coords_manquantes(client, agent_token, auth_header):
    r = client.post('/api/pointage',
                    json={'site_id': 'SITE_BANQ'},
                    headers=auth_header(agent_token))
    assert r.status_code == 400


def test_pointage_coords_hors_plage(client, agent_token, auth_header):
    r = client.post('/api/pointage',
                    json={'site_id': 'SITE_BANQ', 'latitude': 999, 'longitude': 0},
                    headers=auth_header(agent_token))
    assert r.status_code == 400


def test_pointage_site_inexistant(client, agent_token, auth_header):
    r = client.post('/api/pointage',
                    json={'site_id': 'SITE_NOPE',
                          'latitude': SITE_BANQ_LAT, 'longitude': SITE_BANQ_LON},
                    headers=auth_header(agent_token))
    assert r.status_code == 404


def test_alerte_assignation_invalide_creee(client, sup_token, auth_header):
    # AGT004 (Ouédraogo) pas assigné à SITE_BANQ → doit déclencher l'alerte.
    r = client.post('/api/auth/login',
                    json={'email': 'ouedraogo@securite.ci', 'password': 'agent123'})
    tok = r.get_json()['token']
    client.post('/api/pointage',
                json={'site_id': 'SITE_BANQ',
                      'latitude': SITE_BANQ_LAT, 'longitude': SITE_BANQ_LON},
                headers=auth_header(tok))
    r = client.get('/api/alertes', headers=auth_header(sup_token))
    assert r.status_code == 200
    types = {a['type'] for a in r.get_json()}
    assert 'assignation_invalide' in types
