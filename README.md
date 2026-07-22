# Shadow Security — Système de contrôle de présence agents de sécurité

> Les variables d'environnement et le nom du fichier SQLite conservent le
> préfixe historique `SECUREPRESENCE_` pour la rétrocompatibilité des
> déploiements existants — il s'agit uniquement de l'identité visuelle qui
> change.

## Architecture

```
securite_app/
├── app.py                ← Backend Flask (API REST + JWT + SQLAlchemy)
├── templates/
│   └── index.html        ← Frontend web (agent + superviseur, scan QR caméra)
├── data/
│   └── securepresence.db ← Base SQLite (auto-créée, migration db.json transparente)
├── tests/                ← Suite pytest
└── requirements.txt
```

---

## Fonctionnalités

### Authentification JWT
- Hash de mot de passe `werkzeug.security` (scrypt/pbkdf2 — *jamais* SHA-256 brut)
- Token Bearer 12 h, `SECRET_KEY` chargée depuis `SECUREPRESENCE_SECRET_KEY`
- Rôles : **superviseur** (accès total) / **agent** (pointage + ses sites)
- Rate-limit : 5 tentatives de login par minute et par IP

### Pointage QR Code + GPS
- Scan caméra réel (bibliothèque `html5-qrcode`, fallback saisie manuelle)
- QR Code par site (JSON `{site_id, nom, v}`), corrigé d'erreur H pour scan rapide
- Vérification GPS : formule Haversine, rayon configurable 10-5000 m
- **Contrôle d'assignation** : un agent ne peut pointer que sur ses sites assignés (403 + alerte sinon)
- Statut : à l'heure / retard (seuil 15 min) / hors zone

### Téléchargements sans fuite de token
- QR PNG et affiche PDF récupérés via `fetch` + `Authorization: Bearer` → blob
- Partage externe : URL signée courte (`itsdangerous`, TTL 5 min) sur `/dl/affiche/<token>`
- Plus aucun JWT en query string (anti-fuite via Referer / historiques de navigation)

### Module d'administration
- CRUD complet sites (lat/lon, rayon, horaires, statut actif/inactif)
- CRUD agents (création, édition, activation/désactivation, mot de passe auto-généré)
- Assignation explicite agents ↔ site (cases à cocher dans la modale site)

### Affiches QR Code PDF
- Format A4, en-tête bleu marine, QR haute résolution
- Instructions, horaires, rayon, date de génération

### Alertes automatiques
- `gps_invalide` : pointage hors zone
- `retard` : arrivée tardive
- `assignation_invalide` : tentative de pointage hors assignation
- En production : connecter Twilio (SMS) ou SendGrid (email) dans `creer_alerte`

---

## Installation

```bash
# 1. Dépendances
pip install -r requirements.txt

# 2. Clé de signature (obligatoire en production)
# PowerShell :
$env:SECUREPRESENCE_SECRET_KEY = python -c "import secrets;print(secrets.token_urlsafe(48))"
# bash :
export SECUREPRESENCE_SECRET_KEY=$(python -c "import secrets;print(secrets.token_urlsafe(48))")

# 3. Lancer le serveur
python app.py

# 4. Ouvrir dans le navigateur
# http://localhost:5000   (dev local)
# https://votre-domaine    (prod — HTTPS requis pour la caméra mobile)
```

> ⚠️ La caméra du navigateur n'est accessible que sur `localhost` ou en **HTTPS**.
> Pour tester sur mobile, exposez via un tunnel TLS (Cloudflare Tunnel, ngrok, etc.).

### Variables d'environnement

| Variable                          | Défaut                          | Description                                    |
|-----------------------------------|---------------------------------|------------------------------------------------|
| `SECUREPRESENCE_SECRET_KEY`       | clé éphémère (warning console)  | Clé HMAC JWT + URLs signées (≥ 32 octets)      |
| `SECUREPRESENCE_DB_URI`           | `sqlite:///data/securepresence.db` | URI SQLAlchemy (PostgreSQL recommandé en prod) |
| `SECUREPRESENCE_CORS_ORIGINS`     | `*`                             | Origines CORS autorisées (CSV)                 |
| `SECUREPRESENCE_DEBUG`            | `0`                             | `1` pour activer le mode debug Flask           |

---

## Comptes par défaut

| Rôle         | Email                        | Mot de passe |
|--------------|------------------------------|--------------|
| Superviseur  | superviseur@securite.ci      | super123     |
| Agent 1      | kone@securite.ci             | agent123     |
| Agent 2      | traore@securite.ci           | agent123     |
| Agent 3      | diallo@securite.ci           | agent123     |
| Agent 4      | ouedraogo@securite.ci        | agent123     |

---

## API Endpoints

| Méthode | Endpoint                              | Description                                     | Accès        |
|---------|---------------------------------------|-------------------------------------------------|--------------|
| POST    | /api/auth/login                       | Connexion → token JWT (rate-limited 5/min)      | Public       |
| GET     | /api/auth/me                          | Profil utilisateur courant                      | Tous         |
| GET     | /api/sites                            | Liste des sites (filtrée pour les agents)       | Tous         |
| POST    | /api/sites                            | Créer un site                                   | Superviseur  |
| PUT     | /api/sites/{id}                       | Modifier un site (partiel ou total)             | Superviseur  |
| PUT     | /api/sites/{id}/agents                | Remplacer la liste d'agents assignés            | Superviseur  |
| POST    | /api/sites/{id}/share-link            | URL signée courte pour partager l'affiche PDF   | Superviseur  |
| GET     | /api/sites/{id}/qrcode                | Image PNG du QR Code (Bearer requis)            | Tous         |
| GET     | /api/sites/{id}/affiche-pdf           | Affiche PDF imprimable (Bearer requis)          | Tous         |
| GET     | /dl/affiche/{token}                   | Téléchargement PDF via URL signée               | Public signé |
| POST    | /api/pointage                         | Enregistrer un pointage (GPS + assignation)     | Tous         |
| GET     | /api/pointages?date=YYYY-MM-DD        | Liste des pointages (filtrée pour les agents)   | Tous         |
| GET     | /api/dashboard                        | Stats du tableau de bord                        | Superviseur  |
| GET     | /api/alertes                          | Liste des alertes                               | Superviseur  |
| PUT     | /api/alertes/{id}/lue                 | Marquer alerte comme lue                        | Superviseur  |
| GET     | /api/agents                           | Liste des agents (avec sites assignés)          | Superviseur  |
| POST    | /api/agents                           | Créer un agent (mot de passe auto si vide)      | Superviseur  |
| PUT     | /api/agents/{id}                      | Modifier un agent                               | Superviseur  |
| PATCH   | /api/agents/{id}/actif                | Activer / désactiver un agent                   | Superviseur  |

---

## Tests

```bash
pip install pytest
pytest -q
```

La suite couvre l'authentification, le rate-limit login, le contrôle d'assignation,
la validation GPS, les URLs signées et le CRUD admin.

---

## Intégration SMS (Twilio) — Production

Dans `app.py`, remplacer la fonction `creer_alerte` :

```python
from twilio.rest import Client

def send_sms_alert(message, to_phone):
    client = Client("TWILIO_SID", "TWILIO_TOKEN")
    client.messages.create(
        body=message,
        from_="+1XXXXXXXXXX",  # Votre numéro Twilio
        to=to_phone
    )
```

## Intégration Email (SendGrid) — Production

```python
import sendgrid
from sendgrid.helpers.mail import Mail

def send_email_alert(subject, message, to_email):
    sg = sendgrid.SendGridAPIClient(api_key="SENDGRID_API_KEY")
    mail = Mail(from_email="alerte@securite.ci",
                to_emails=to_email, subject=subject, plain_text_content=message)
    sg.send(mail)
```

## Cron job pour détecter les absences

```bash
# crontab -e
# Vérifier les absences à 9h30 chaque matin
30 9 * * * python3 /chemin/securite_app/check_absences.py
```

---

## Déploiement sur serveur (Ubuntu)

```bash
pip install gunicorn
gunicorn -w 4 -b 0.0.0.0:5000 app:app

# Avec nginx (reverse proxy)
# Voir conf nginx standard pour Flask
```

---

## Sécurité production — check-list

- [x] Hash mot de passe robuste (`werkzeug.security`)
- [x] `SECRET_KEY` via variable d'environnement
- [x] Plus de JWT en query string (URLs signées courtes pour les téléchargements)
- [x] Contrôle d'assignation agent ↔ site côté backend
- [x] SQLite/SQLAlchemy (concurrence sûre, transactions atomiques)
- [x] Rate-limit `/api/auth/login` (5/min/IP via `flask-limiter`)
- [x] Entêtes de sécurité (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy)
- [ ] HTTPS (certificat Let's Encrypt) — à configurer au niveau du reverse proxy
- [ ] `SECUREPRESENCE_CORS_ORIGINS` restreint aux domaines autorisés
- [ ] PostgreSQL en remplacement de SQLite si > 1 instance gunicorn
- [ ] Sauvegardes régulières de `data/securepresence.db`
- [ ] Rotation des QR Codes (TOTP) pour empêcher la réutilisation par photo
"# shadow" 
"# shadow" 
