"""Tests pointage : assignation, validation GPS, alertes, rondes, preuve photo."""
import app as app_module

# Coordonnées de référence du SITE_BANQ : 5.3484, -4.0024 (rayon 100m par défaut).
SITE_BANQ_LAT = 5.3484
SITE_BANQ_LON = -4.0024

# Petite image JPEG valide encodée en data-URL (1x1 px) pour les preuves photo.
PHOTO_DATA_URL = (
    'data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAP//////////'
    '////////////////////////////////////////////////////////////////'
    '////////////2wBDAf//////////////////////////////////////////////'
    '////////////////////////////////////////wAARCAABAAEDASIAAhEBAxEB/8QA'
    'FQABAQAAAAAAAAAAAAAAAAAAAAf/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/8QAFQEBAQAA'
    'AAAAAAAAAAAAAAAAAAX/xAAUEQEAAAAAAAAAAAAAAAAAAAAA/9oADAMBAAIRAxEAPwCd'
    'ABmX/9k=')


def _ajouter_ronde_a_banq(client, sup_token, auth_header, delai_min=0, delai_max=0):
    """Ajoute une ronde à SITE_BANQ (auquel AGT001/kone est déjà assigné) et
    retourne (site_id, ronde_token).

    On réutilise SITE_BANQ plutôt que de créer un nouveau site assigné à AGT001,
    afin de ne pas perturber `test_agent_voit_uniquement_ses_sites` qui vérifie
    la liste exacte des sites de l'agent sur la base partagée."""
    r = client.put('/api/sites/SITE_BANQ',
                   json={'rondes': [{'nom': 'Point A', 'ordre': 1,
                                     'delai_min_minutes': delai_min,
                                     'delai_max_minutes': delai_max}]},
                   headers=auth_header(sup_token))
    assert r.status_code == 200, r.get_json()
    ronde_id = r.get_json()['rondes'][0]['id']
    with app_module.app.app_context():
        ronde = app_module.db.session.get(app_module.Ronde, ronde_id)
        token = ronde.token
    return 'SITE_BANQ', token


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


# ─────────────── RONDES : intervalle + preuve photo ───────────────

def test_pointage_ronde_avec_photo(client, sup_token, agent_token, auth_header):
    site_id, token = _ajouter_ronde_a_banq(client, sup_token, auth_header)
    r = client.post('/api/pointage',
                    json={'site_id': site_id, 'ronde_token': token,
                          'latitude': SITE_BANQ_LAT, 'longitude': SITE_BANQ_LON,
                          'photo': PHOTO_DATA_URL},
                    headers=auth_header(agent_token))
    assert r.status_code == 200, r.get_json()
    p = r.get_json()['pointage']
    assert p['type'] == 'ronde'
    assert p['ronde_nom'] == 'Point A'
    assert p['has_photo'] is True
    # La preuve est servie via l'endpoint dédié.
    r2 = client.get(p['photo_url'], headers=auth_header(agent_token))
    assert r2.status_code == 200
    assert r2.mimetype.startswith('image/')


def test_pointage_ronde_photo_invalide_refuse(client, sup_token, agent_token, auth_header):
    site_id, token = _ajouter_ronde_a_banq(client, sup_token, auth_header)
    r = client.post('/api/pointage',
                    json={'site_id': site_id, 'ronde_token': token,
                          'latitude': SITE_BANQ_LAT, 'longitude': SITE_BANQ_LON,
                          'photo': 'pas-une-image'},
                    headers=auth_header(agent_token))
    assert r.status_code == 400


def test_pointage_ronde_token_inconnu(client, sup_token, agent_token, auth_header):
    site_id, _ = _ajouter_ronde_a_banq(client, sup_token, auth_header)
    r = client.post('/api/pointage',
                    json={'site_id': site_id, 'ronde_token': 'jeton-bidon',
                          'latitude': SITE_BANQ_LAT, 'longitude': SITE_BANQ_LON,
                          'photo': PHOTO_DATA_URL},
                    headers=auth_header(agent_token))
    assert r.status_code == 404


def test_pointage_ronde_trop_precoce_refuse(client, sup_token, agent_token, auth_header):
    # Délai min de 30 min : deux passages successifs immédiats → le 2e est refusé.
    site_id, token = _ajouter_ronde_a_banq(client, sup_token, auth_header,
                                           delai_min=30)
    body = {'site_id': site_id, 'ronde_token': token,
            'latitude': SITE_BANQ_LAT, 'longitude': SITE_BANQ_LON,
            'photo': PHOTO_DATA_URL}
    r1 = client.post('/api/pointage', json=body, headers=auth_header(agent_token))
    assert r1.status_code == 200, r1.get_json()
    r2 = client.post('/api/pointage', json=body, headers=auth_header(agent_token))
    assert r2.status_code == 400
    assert 'précoce' in r2.get_json()['error'].lower()
    # Une alerte d'intervalle doit avoir été créée.
    r = client.get('/api/alertes', headers=auth_header(sup_token))
    types = {a['type'] for a in r.get_json()}
    assert 'ronde_intervalle' in types


def test_photo_preuve_acces_refuse_autre_agent(client, sup_token, agent_token, auth_header):
    site_id, token = _ajouter_ronde_a_banq(client, sup_token, auth_header)
    r = client.post('/api/pointage',
                    json={'site_id': site_id, 'ronde_token': token,
                          'latitude': SITE_BANQ_LAT, 'longitude': SITE_BANQ_LON,
                          'photo': PHOTO_DATA_URL},
                    headers=auth_header(agent_token))
    photo_url = r.get_json()['pointage']['photo_url']
    # Un autre agent (Traoré, AGT002) ne doit pas voir la preuve de Koné.
    r_login = client.post('/api/auth/login',
                          json={'email': 'traore@securite.ci', 'password': 'agent123'})
    other = r_login.get_json()['token']
    r2 = client.get(photo_url, headers=auth_header(other))
    assert r2.status_code == 403
    # Le superviseur, lui, y a accès.
    r3 = client.get(photo_url, headers=auth_header(sup_token))
    assert r3.status_code == 200
