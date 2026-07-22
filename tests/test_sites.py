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
