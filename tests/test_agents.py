"""Tests CRUD agents : création, modification, activation, contrôle d'accès."""


def test_list_agents_superviseur(client, sup_token, auth_header):
    r = client.get('/api/agents', headers=auth_header(sup_token))
    assert r.status_code == 200
    body = r.get_json()
    assert len(body) >= 4
    assert all('password_hash' not in a for a in body)


def test_list_agents_agent_interdit(client, agent_token, auth_header):
    r = client.get('/api/agents', headers=auth_header(agent_token))
    assert r.status_code == 403


def test_create_agent_password_auto(client, sup_token, auth_header):
    r = client.post('/api/agents',
                    json={'nom': 'Nouveau Test', 'email': 'nouveau.test@securite.ci',
                          'telephone': '+22507999999'},
                    headers=auth_header(sup_token))
    assert r.status_code == 201
    body = r.get_json()
    assert body['id'].startswith('AGT')
    # Le mot de passe généré est renvoyé une seule fois.
    assert 'password_genere' in body
    assert len(body['password_genere']) >= 10
    # L'agent peut effectivement se connecter avec ce mot de passe.
    r2 = client.post('/api/auth/login',
                     json={'email': 'nouveau.test@securite.ci',
                           'password': body['password_genere']})
    assert r2.status_code == 200


def test_create_agent_email_existant_409(client, sup_token, auth_header):
    r = client.post('/api/agents',
                    json={'nom': 'Doublon', 'email': 'kone@securite.ci'},
                    headers=auth_header(sup_token))
    assert r.status_code == 409


def test_create_agent_email_invalide_400(client, sup_token, auth_header):
    r = client.post('/api/agents',
                    json={'nom': 'X', 'email': 'pas-un-email'},
                    headers=auth_header(sup_token))
    assert r.status_code == 400


def test_create_agent_password_trop_court(client, sup_token, auth_header):
    r = client.post('/api/agents',
                    json={'nom': 'X', 'email': 'court@securite.ci', 'password': '1234'},
                    headers=auth_header(sup_token))
    assert r.status_code == 400


def test_update_agent_modifie_nom(client, sup_token, auth_header):
    r = client.put('/api/agents/AGT002',
                   json={'nom': 'Traoré Aminata Modifié'},
                   headers=auth_header(sup_token))
    assert r.status_code == 200
    assert r.get_json()['nom'] == 'Traoré Aminata Modifié'


def test_toggle_agent_actif(client, sup_token, auth_header):
    # Désactivation
    r = client.patch('/api/agents/AGT004/actif',
                     json={'actif': False},
                     headers=auth_header(sup_token))
    assert r.status_code == 200
    assert r.get_json()['actif'] is False
    # Un agent désactivé ne peut plus se logger
    r2 = client.post('/api/auth/login',
                     json={'email': 'ouedraogo@securite.ci', 'password': 'agent123'})
    assert r2.status_code == 401
    # Réactivation
    client.patch('/api/agents/AGT004/actif',
                 json={'actif': True},
                 headers=auth_header(sup_token))


def test_create_agent_par_agent_refuse(client, agent_token, auth_header):
    r = client.post('/api/agents',
                    json={'nom': 'X', 'email': 'x@y.z'},
                    headers=auth_header(agent_token))
    assert r.status_code == 403


def test_dashboard_acces_superviseur(client, sup_token, auth_header):
    r = client.get('/api/dashboard', headers=auth_header(sup_token))
    assert r.status_code == 200
    body = r.get_json()
    for key in ('presents', 'absents', 'retards', 'sites_actifs',
                'pointages_recent', 'alertes_recent'):
        assert key in body


def test_dashboard_acces_agent_refuse(client, agent_token, auth_header):
    r = client.get('/api/dashboard', headers=auth_header(agent_token))
    assert r.status_code == 403
