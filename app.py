"""
Shadow Security - Système de contrôle de présence agents de sécurité
Backend Flask avec JWT, géolocalisation, QR Codes, alertes

Note : les variables d'environnement et le nom du fichier SQLite conservent
le préfixe historique « SECUREPRESENCE_ » pour ne pas casser les déploiements
existants (sessions JWT, liens signés et données utilisateur en cours).
"""

import json, os, sys, uuid, math, secrets, re, time, threading, base64, io
from collections import deque
from functools import wraps
from datetime import datetime, timedelta, timezone
from flask import Flask, request, jsonify, send_from_directory, send_file, g

# Évite les UnicodeEncodeError sur consoles Windows (cp1252) lors des print() d'amorçage.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding='utf-8', errors='replace')
    except (AttributeError, ValueError):
        pass
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import (Column, String, Integer, Float, Boolean, DateTime,
                        ForeignKey, Table, Text, text, inspect as sqla_inspect)
from sqlalchemy.orm import relationship
from werkzeug.security import generate_password_hash, check_password_hash
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
import jwt

try:
    from email_validator import validate_email, EmailNotValidError
except ImportError:
    validate_email = None
    EmailNotValidError = Exception

app = Flask(__name__, static_folder='static', template_folder='templates')

# ─────────────── CONFIGURATION ───────────────
# La SECRET_KEY DOIT être fournie via variable d'environnement en production.
_env_secret = os.environ.get('SECUREPRESENCE_SECRET_KEY')
if not _env_secret:
    _env_secret = secrets.token_urlsafe(48)
    print("⚠️  SECUREPRESENCE_SECRET_KEY non définie — clé éphémère générée")
    print("    Les tokens JWT seront invalidés à chaque redémarrage du serveur.")
    print("    En production: $env:SECUREPRESENCE_SECRET_KEY = '<clé aléatoire 32+ octets>'")
app.config['SECRET_KEY'] = _env_secret

os.makedirs('data', exist_ok=True)
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get(
    'SECUREPRESENCE_DB_URI', 'sqlite:///' + os.path.abspath('data/securepresence.db'))
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

_allowed_origins = os.environ.get('SECUREPRESENCE_CORS_ORIGINS', '*')
CORS(app, resources={r"/api/*": {"origins": _allowed_origins}})

# ─────────────── COMPTE ADMIN & SMTP ───────────────
# Compte administrateur permanent (rôle superviseur). Modifiable via variables
# d'environnement ; les valeurs par défaut correspondent au compte de production.
ADMIN_EMAIL = os.environ.get('SECUREPRESENCE_ADMIN_EMAIL', 'admin@shadowguard-ci.com').strip().lower()
ADMIN_PASSWORD = os.environ.get('SECUREPRESENCE_ADMIN_PASSWORD', 'Shadow@2026#')
ADMIN_NOM = os.environ.get('SECUREPRESENCE_ADMIN_NOM', 'Administrateur')

# Serveur SMTP sortant (o2switch — SSL implicite sur le port 465 par défaut).
# Identifiants par défaut alignés sur le compte admin ; surchargeables via env.
SMTP_HOST = os.environ.get('SECUREPRESENCE_SMTP_HOST', 'cygne.o2switch.net')
SMTP_PORT = int(os.environ.get('SECUREPRESENCE_SMTP_PORT', '465'))
SMTP_USER = os.environ.get('SECUREPRESENCE_SMTP_USER', ADMIN_EMAIL)
SMTP_PASSWORD = os.environ.get('SECUREPRESENCE_SMTP_PASSWORD', ADMIN_PASSWORD)
SMTP_FROM = os.environ.get('SECUREPRESENCE_SMTP_FROM', SMTP_USER)
# Destinataire des alertes (par défaut l'admin). Vide = envoi d'e-mail désactivé.
ALERT_EMAIL_TO = os.environ.get('SECUREPRESENCE_ALERT_EMAIL_TO', ADMIN_EMAIL).strip()
# Interrupteur global : on n'envoie des e-mails que si explicitement activé.
SMTP_ENABLED = os.environ.get('SECUREPRESENCE_SMTP_ENABLED', '0') == '1'
# Injecte des données de démonstration (agents/sites/pointages) uniquement quand
# demandé — utilisé par la suite de tests. En production la base ne contient que
# le compte admin, les agents étant ajoutés manuellement.
SEED_DEMO_DATA = os.environ.get('SECUREPRESENCE_SEED_DEMO', '0') == '1'

db = SQLAlchemy(app)
_resource_signer = URLSafeTimedSerializer(app.config['SECRET_KEY'], salt='securepresence-resource')

EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
RESOURCE_LINK_TTL = 300        # secondes — durée de vie d'un lien signé partageable
LATE_THRESHOLD_MIN = 15        # minutes au-delà de l'heure prévue pour qualifier un retard
# Taille maximale d'une photo de preuve (chaîne base64/data-URL reçue du client).
# ~6 Mo de base64 ≈ 4,5 Mo décodés — largement suffisant pour une photo caméra JPEG.
MAX_PHOTO_B64 = 6_000_000

# ─────────────── RATE LIMITING (sliding window in-memory) ───────────────
# Implémentation légère sans dépendance externe. Pour multi-worker, brancher Redis.
LOGIN_RATE_LIMIT = int(os.environ.get('SECUREPRESENCE_LOGIN_RATE', '5'))   # tentatives
LOGIN_RATE_WINDOW = int(os.environ.get('SECUREPRESENCE_LOGIN_WINDOW', '60'))  # secondes
_rate_buckets = {}
_rate_lock = threading.Lock()

def _client_ip():
    fwd = request.headers.get('X-Forwarded-For', '')
    return (fwd.split(',')[0].strip() if fwd else request.remote_addr) or 'unknown'

def rate_limit(max_calls, window_s, key_fn=None):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            key = (fn.__name__, (key_fn or _client_ip)())
            now = time.monotonic()
            with _rate_lock:
                bucket = _rate_buckets.setdefault(key, deque())
                while bucket and now - bucket[0] > window_s:
                    bucket.popleft()
                if len(bucket) >= max_calls:
                    retry = int(window_s - (now - bucket[0])) + 1
                    resp = jsonify({"error": "Trop de tentatives, réessayez plus tard"})
                    resp.headers['Retry-After'] = str(retry)
                    return resp, 429
                bucket.append(now)
            return fn(*a, **kw)
        return wrapper
    return deco

def _reset_rate_limits():
    with _rate_lock:
        _rate_buckets.clear()

# ─────────────── MODÈLES ───────────────

site_agents = Table(
    'site_agents', db.metadata,
    Column('site_id', String(32), ForeignKey('sites.id', ondelete='CASCADE'), primary_key=True),
    Column('user_id', String(32), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True),
)

class User(db.Model):
    __tablename__ = 'users'
    id = Column(String(32), primary_key=True)
    nom = Column(String(120), nullable=False)
    email = Column(String(180), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False, default='agent')  # 'agent' | 'superviseur'
    telephone = Column(String(40), default='')
    actif = Column(Boolean, default=True, nullable=False)
    cree_le = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    sites_assignes = relationship('Site', secondary=site_agents, back_populates='agents')

    def to_dict(self, include_sites=False):
        d = {'id': self.id, 'nom': self.nom, 'email': self.email, 'role': self.role,
             'telephone': self.telephone or '', 'actif': self.actif}
        if include_sites:
            d['sites_assignes'] = [s.id for s in self.sites_assignes]
        return d

class Site(db.Model):
    __tablename__ = 'sites'
    id = Column(String(32), primary_key=True)
    nom = Column(String(120), nullable=False)
    adresse = Column(String(255), default='')
    latitude = Column(Float, nullable=False)
    longitude = Column(Float, nullable=False)
    rayon_metres = Column(Integer, default=100, nullable=False)
    actif = Column(Boolean, default=True, nullable=False)
    heure_debut = Column(String(5), default='08:00')  # 'HH:MM'
    heure_fin = Column(String(5), default='18:00')
    agents = relationship('User', secondary=site_agents, back_populates='sites_assignes')
    rondes = relationship('Ronde', back_populates='site',
                          cascade='all, delete-orphan',
                          order_by='Ronde.ordre')

    def to_dict(self):
        return {'id': self.id, 'nom': self.nom, 'adresse': self.adresse,
                'latitude': self.latitude, 'longitude': self.longitude,
                'rayon_metres': self.rayon_metres, 'actif': self.actif,
                'heure_debut': self.heure_debut, 'heure_fin': self.heure_fin,
                'agents_assignes': [a.id for a in self.agents],
                'rondes': [r.to_dict() for r in self.rondes]}

class Ronde(db.Model):
    """Point de passage d'une ronde rattaché à un site.

    Chaque ronde porte un jeton unique encodé dans son QR Code et des délais
    minimal/maximal (en minutes) attendus par rapport à la ronde précédente
    effectuée par l'agent sur ce site — c'est ce qui permet de contrôler le
    rythme des passages."""
    __tablename__ = 'rondes'
    id = Column(String(32), primary_key=True)
    site_id = Column(String(32), ForeignKey('sites.id', ondelete='CASCADE'),
                     nullable=False, index=True)
    nom = Column(String(120), nullable=False)
    ordre = Column(Integer, default=1, nullable=False)          # ordre de passage
    token = Column(String(64), unique=True, nullable=False, index=True)  # jeton QR
    delai_min_minutes = Column(Integer, default=0, nullable=False)
    delai_max_minutes = Column(Integer, default=0, nullable=False)  # 0 = pas de max
    actif = Column(Boolean, default=True, nullable=False)
    site = relationship('Site', back_populates='rondes')

    def to_dict(self, include_token=False):
        # Le jeton n'est jamais exposé dans les réponses JSON : il ne circule que
        # dans l'image du QR Code générée côté serveur.
        d = {'id': self.id, 'site_id': self.site_id, 'nom': self.nom,
             'ordre': self.ordre,
             'delai_min_minutes': self.delai_min_minutes,
             'delai_max_minutes': self.delai_max_minutes,
             'actif': self.actif,
             'qr_url': f'/api/rondes/{self.id}/qrcode'}
        if include_token:
            d['token'] = self.token
        return d

class Pointage(db.Model):
    __tablename__ = 'pointages'
    id = Column(String(16), primary_key=True)
    agent_id = Column(String(32), ForeignKey('users.id'), nullable=False, index=True)
    agent_nom = Column(String(120), nullable=False)
    site_id = Column(String(32), ForeignKey('sites.id'), nullable=False, index=True)
    site_nom = Column(String(120), nullable=False)
    type = Column(String(20), nullable=False)        # arrivee | ronde | depart
    statut = Column(String(20), nullable=False)      # a_l_heure | retard
    timestamp = Column(DateTime, nullable=False, index=True)
    latitude = Column(Float, nullable=False)
    longitude = Column(Float, nullable=False)
    distance_metres = Column(Float, nullable=False)
    retard_minutes = Column(Integer, default=0)
    ronde_id = Column(String(32), ForeignKey('rondes.id'), nullable=True, index=True)
    ronde_nom = Column(String(120), nullable=True)
    # Preuve visuelle : data-URL base64 (image JPEG) liée de façon permanente au
    # pointage. Servie uniquement via /api/pointages/<id>/photo (accès contrôlé).
    photo_data = Column(Text, nullable=True)

    def to_dict(self):
        return {'id': self.id, 'agent_id': self.agent_id, 'agent_nom': self.agent_nom,
                'site_id': self.site_id, 'site_nom': self.site_nom,
                'type': self.type, 'statut': self.statut,
                'timestamp': self.timestamp.isoformat(),
                'latitude': self.latitude, 'longitude': self.longitude,
                'distance_metres': self.distance_metres,
                'retard_minutes': self.retard_minutes or 0,
                'ronde_id': self.ronde_id, 'ronde_nom': self.ronde_nom,
                'photo_url': (f'/api/pointages/{self.id}/photo'
                              if self.photo_data else None),
                'has_photo': bool(self.photo_data)}

class Alerte(db.Model):
    __tablename__ = 'alertes'
    id = Column(String(16), primary_key=True)
    type = Column(String(30), nullable=False)
    agent_id = Column(String(32), nullable=True)
    site_id = Column(String(32), nullable=True)
    message = Column(String(500), nullable=False)
    timestamp = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc), index=True)
    lue = Column(Boolean, default=False, nullable=False)

    def to_dict(self):
        return {'id': self.id, 'type': self.type, 'agent_id': self.agent_id,
                'site_id': self.site_id, 'message': self.message,
                'timestamp': self.timestamp.isoformat(), 'lue': self.lue}

# ─────────────── HELPERS ───────────────

def haversine(lat1, lon1, lat2, lon2):
    """Distance GPS en mètres entre deux coordonnées (formule Haversine)."""
    R = 6371000
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlam = math.radians(lon2 - lon1)
    a = math.sin(dphi/2)**2 + math.cos(phi1)*math.cos(phi2)*math.sin(dlam/2)**2
    return R * 2 * math.atan2(math.sqrt(a), math.sqrt(1-a))

def is_valid_email(addr):
    if not addr or not isinstance(addr, str):
        return False
    if validate_email is not None:
        try:
            validate_email(addr, check_deliverability=False)
            return True
        except EmailNotValidError:
            return False
    return bool(EMAIL_RE.match(addr))

def generate_strong_password(length=12):
    """Mot de passe URL-safe cryptographiquement sûr."""
    return secrets.token_urlsafe(length)[:length]

def send_email(sujet, corps, destinataire=None):
    """Envoie un e-mail via le serveur SMTP configuré (SSL sur le port 465).

    N'échoue jamais bruyamment : si SMTP est désactivé ou en erreur, on journalise
    simplement — l'envoi d'alertes ne doit pas bloquer le pointage.
    """
    dest = (destinataire or ALERT_EMAIL_TO or '').strip()
    if not SMTP_ENABLED or not dest or not SMTP_HOST:
        return False
    try:
        import smtplib
        from email.mime.text import MIMEText
        msg = MIMEText(corps, 'plain', 'utf-8')
        msg['Subject'] = sujet
        msg['From'] = SMTP_FROM
        msg['To'] = dest
        if SMTP_PORT == 465:
            server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=10)
        else:
            server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10)
            server.starttls()
        with server:
            if SMTP_USER:
                server.login(SMTP_USER, SMTP_PASSWORD)
            server.sendmail(SMTP_FROM, [dest], msg.as_string())
        return True
    except Exception as e:  # pragma: no cover - dépend du réseau/serveur SMTP
        print(f"[SMTP] Échec d'envoi de l'e-mail: {e}")
        return False

def creer_alerte(type_alerte, agent_id, site_id, message):
    a = Alerte(id=uuid.uuid4().hex[:16], type=type_alerte, agent_id=agent_id,
               site_id=site_id, message=message,
               timestamp=datetime.now(timezone.utc), lue=False)
    db.session.add(a)
    print(f"[ALERTE] {type_alerte}: {message}")
    # Notification e-mail de l'alerte (best-effort, ne bloque pas le pointage).
    send_email(f"[Shadow Security] Alerte : {type_alerte}", message)
    return a

def _decode_jwt(token):
    """Décode un JWT et retourne l'utilisateur associé, ou None."""
    if not token:
        return None
    try:
        payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None
    user = db.session.get(User, payload.get('user_id'))
    if user and user.actif:
        return user
    return None

def get_user_from_token(req):
    """Authentification par header Bearer uniquement (plus de token en query string)."""
    auth = req.headers.get('Authorization', '')
    if auth.startswith('Bearer '):
        return _decode_jwt(auth[7:])
    return None

# ─────────────── DÉCORATEURS ───────────────

def auth_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_user_from_token(request)
        if not user:
            return jsonify({"error": "Non autorisé"}), 401
        g.user = user
        return fn(*args, **kwargs)
    return wrapper

def role_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = get_user_from_token(request)
            if not user:
                return jsonify({"error": "Non autorisé"}), 401
            if user.role not in roles:
                return jsonify({"error": "Accès refusé"}), 403
            g.user = user
            return fn(*args, **kwargs)
        return wrapper
    return deco

# ─────────────── LIENS SIGNÉS (téléchargements partageables) ───────────────

def make_resource_token(purpose, resource_id, user_id):
    """Génère un jeton signé court à usage unique-ressource (ex: PDF d'affiche)."""
    return _resource_signer.dumps({'p': purpose, 'r': resource_id, 'u': user_id})

def verify_resource_token(token, expected_purpose):
    try:
        data = _resource_signer.loads(token, max_age=RESOURCE_LINK_TTL)
    except SignatureExpired:
        return None, "Lien expiré"
    except BadSignature:
        return None, "Lien invalide"
    if data.get('p') != expected_purpose:
        return None, "Lien invalide"
    return data, None

# ─────────────── AUTH ───────────────

@app.route('/api/auth/login', methods=['POST'])
@rate_limit(LOGIN_RATE_LIMIT, LOGIN_RATE_WINDOW)
def login():
    data = request.get_json(silent=True) or {}
    email = (data.get('email') or '').strip().lower()
    pwd = data.get('password') or ''
    if not email or not pwd:
        return jsonify({"error": "Email et mot de passe requis"}), 400
    user = User.query.filter_by(email=email).first()
    if not user or not user.actif or not check_password_hash(user.password_hash, pwd):
        return jsonify({"error": "Identifiants incorrects"}), 401
    token = jwt.encode({
        'user_id': user.id,
        'role': user.role,
        'exp': datetime.now(timezone.utc) + timedelta(hours=12)
    }, app.config['SECRET_KEY'], algorithm='HS256')
    return jsonify({"token": token, "user": user.to_dict()})

@app.route('/api/auth/me', methods=['GET'])
@auth_required
def me():
    return jsonify(g.user.to_dict(include_sites=True))

# ─────────────── SITES ───────────────

@app.route('/api/sites', methods=['GET'])
@auth_required
def get_sites():
    user = g.user
    if user.role == 'agent':
        sites = user.sites_assignes
    else:
        sites = Site.query.order_by(Site.nom).all()
    return jsonify([s.to_dict() for s in sites])

def _parse_site_payload(data, partial=False):
    """Valide et normalise un payload site. Retourne (kwargs, agents_ids, error)."""
    out, error = {}, None
    try:
        if 'nom' in data or not partial:
            nom = (data.get('nom') or '').strip()
            if not nom:
                return None, None, "Nom du site requis"
            out['nom'] = nom
        if 'adresse' in data or not partial:
            out['adresse'] = (data.get('adresse') or '').strip()
        if 'latitude' in data or not partial:
            lat = float(data.get('latitude'))
            if not -90 <= lat <= 90:
                return None, None, "Latitude hors plage [-90, 90]"
            out['latitude'] = lat
        if 'longitude' in data or not partial:
            lon = float(data.get('longitude'))
            if not -180 <= lon <= 180:
                return None, None, "Longitude hors plage [-180, 180]"
            out['longitude'] = lon
        if 'rayon_metres' in data or not partial:
            r = int(data.get('rayon_metres', 100))
            if not 10 <= r <= 5000:
                return None, None, "Rayon doit être entre 10 et 5000 m"
            out['rayon_metres'] = r
        for hkey in ('heure_debut', 'heure_fin'):
            if hkey in data or not partial:
                hv = data.get(hkey, '08:00' if hkey == 'heure_debut' else '18:00')
                if not re.match(r'^\d{2}:\d{2}$', hv):
                    return None, None, f"Format {hkey} invalide (HH:MM)"
                out[hkey] = hv
        if 'actif' in data:
            out['actif'] = bool(data.get('actif'))
    except (TypeError, ValueError):
        return None, None, "Données numériques invalides"
    agents_ids = data.get('agents_assignes') if 'agents_assignes' in data else None
    return out, agents_ids, error

def _apply_agents_assignment(site, agent_ids):
    """Remplace la liste d'agents assignés à un site, en ignorant les IDs inconnus."""
    if agent_ids is None:
        return
    cleaned = []
    for aid in agent_ids:
        agent = db.session.get(User, aid)
        if agent and agent.role == 'agent':
            cleaned.append(agent)
    site.agents = cleaned

# ─────────────── RONDES & PREUVES PHOTO (helpers) ───────────────

def _gen_ronde_token():
    """Jeton unique et non devinable encodé dans le QR Code d'une ronde."""
    return secrets.token_urlsafe(24)

def _decode_data_url(s):
    """Décode une data-URL base64 → (bytes, mimetype), ou (None, None) si invalide."""
    if not s or not isinstance(s, str):
        return None, None
    mime, b64 = 'image/jpeg', s
    if s.startswith('data:'):
        try:
            header, b64 = s.split(',', 1)
            mime = header[5:].split(';')[0] or 'image/jpeg'
        except ValueError:
            return None, None
    try:
        raw = base64.b64decode(b64, validate=False)
    except (ValueError, TypeError):
        return None, None
    return (raw, mime) if raw else (None, None)

def _clean_photo_input(s):
    """Valide la photo de preuve reçue. Retourne (data_url|None, error|None)."""
    if s is None or s == '':
        return None, None
    if not isinstance(s, str):
        return None, "Photo invalide"
    if len(s) > MAX_PHOTO_B64:
        return None, "Photo trop volumineuse"
    if not s.startswith('data:image/'):
        return None, "Format de photo non supporté"
    raw, _mime = _decode_data_url(s)
    if raw is None:
        return None, "Photo illisible"
    return s, None

def _parse_rondes_payload(rondes):
    """Valide/normalise la liste de rondes reçue. Retourne (liste|None, error|None).

    None (et pas []) signifie « champ absent » → on ne touche pas aux rondes."""
    if rondes is None:
        return None, None
    if not isinstance(rondes, list):
        return None, "Format des rondes invalide"
    cleaned = []
    for rd in rondes:
        if not isinstance(rd, dict):
            return None, "Format d'une ronde invalide"
        nom = (rd.get('nom') or '').strip()
        if not nom:
            return None, "Nom de ronde requis"
        try:
            ordre = int(rd.get('ordre', len(cleaned) + 1))
            dmin = int(rd.get('delai_min_minutes', 0))
            dmax = int(rd.get('delai_max_minutes', 0))
        except (TypeError, ValueError):
            return None, "Valeurs numériques de ronde invalides"
        if ordre < 1:
            return None, "Ordre de ronde invalide"
        if dmin < 0 or dmax < 0:
            return None, "Les délais de ronde doivent être positifs"
        if dmax and dmax < dmin:
            return None, "Le délai max doit être supérieur ou égal au délai min"
        item = {'nom': nom, 'ordre': ordre, 'delai_min_minutes': dmin,
                'delai_max_minutes': dmax, 'actif': bool(rd.get('actif', True))}
        if rd.get('id'):
            item['id'] = rd['id']
        cleaned.append(item)
    return cleaned, None

def _apply_rondes(site, rondes):
    """Synchronise les rondes d'un site : met à jour l'existant, crée les nouvelles,
    supprime celles qui ne figurent plus dans la liste. `rondes` doit être une liste
    déjà validée par `_parse_rondes_payload` (ou None pour ne rien changer)."""
    if rondes is None:
        return
    existing = {r.id: r for r in site.rondes}
    keep_ids = set()
    for rd in rondes:
        rid = rd.get('id')
        ronde = existing.get(rid) if rid else None
        if ronde is None:
            ronde = Ronde(id="RONDE_" + uuid.uuid4().hex[:8].upper(),
                          site_id=site.id, token=_gen_ronde_token())
            db.session.add(ronde)
        ronde.nom = rd['nom']
        ronde.ordre = rd['ordre']
        ronde.delai_min_minutes = rd['delai_min_minutes']
        ronde.delai_max_minutes = rd['delai_max_minutes']
        ronde.actif = rd['actif']
        keep_ids.add(ronde.id)
    for ronde in list(site.rondes):
        if ronde.id not in keep_ids:
            db.session.delete(ronde)

@app.route('/api/sites', methods=['POST'])
@role_required('superviseur')
def create_site():
    data = request.get_json(silent=True) or {}
    fields, agents_ids, err = _parse_site_payload(data, partial=False)
    if err:
        return jsonify({"error": err}), 400
    rondes, rerr = _parse_rondes_payload(data.get('rondes'))
    if rerr:
        return jsonify({"error": rerr}), 400
    site = Site(id="SITE_" + uuid.uuid4().hex[:6].upper(), **fields)
    db.session.add(site)
    db.session.flush()
    _apply_agents_assignment(site, agents_ids or [])
    _apply_rondes(site, rondes)
    db.session.commit()
    return jsonify(site.to_dict()), 201

@app.route('/api/sites/<site_id>', methods=['PUT'])
@role_required('superviseur')
def update_site(site_id):
    site = db.session.get(Site, site_id)
    if not site:
        return jsonify({"error": "Site introuvable"}), 404
    data = request.get_json(silent=True) or {}
    fields, agents_ids, err = _parse_site_payload(data, partial=True)
    if err:
        return jsonify({"error": err}), 400
    rondes, rerr = _parse_rondes_payload(data.get('rondes')) if 'rondes' in data else (None, None)
    if rerr:
        return jsonify({"error": rerr}), 400
    for k, v in fields.items():
        setattr(site, k, v)
    _apply_agents_assignment(site, agents_ids)
    _apply_rondes(site, rondes)
    db.session.commit()
    return jsonify(site.to_dict())

@app.route('/api/sites/<site_id>/agents', methods=['PUT'])
@role_required('superviseur')
def set_site_agents(site_id):
    site = db.session.get(Site, site_id)
    if not site:
        return jsonify({"error": "Site introuvable"}), 404
    data = request.get_json(silent=True) or {}
    _apply_agents_assignment(site, data.get('agents_assignes') or [])
    db.session.commit()
    return jsonify(site.to_dict())

# ─────────────── QR CODE SCAN & POINTAGE ───────────────

@app.route('/api/pointage', methods=['POST'])
@auth_required
def enregistrer_pointage():
    user = g.user
    data = request.get_json(silent=True) or {}

    site = db.session.get(Site, data.get('site_id'))
    if not site or not site.actif:
        return jsonify({"error": "Site introuvable ou inactif"}), 404

    # ── Vérification d'assignation : agent → site ──
    if user.role == 'agent' and site not in user.sites_assignes:
        creer_alerte("assignation_invalide", user.id, site.id,
                     f"{user.nom} a tenté de pointer sur {site.nom} sans y être assigné")
        db.session.commit()
        return jsonify({"error": "Vous n'êtes pas assigné à ce site"}), 403

    # ── Vérification GPS ──
    try:
        lat_agent = float(data.get('latitude'))
        lon_agent = float(data.get('longitude'))
    except (TypeError, ValueError):
        return jsonify({"error": "Coordonnées GPS manquantes ou invalides"}), 400
    if not (-90 <= lat_agent <= 90 and -180 <= lon_agent <= 180):
        return jsonify({"error": "Coordonnées GPS hors plage"}), 400

    distance = haversine(lat_agent, lon_agent, site.latitude, site.longitude)
    gps_ok = distance <= site.rayon_metres
    gps_info = {"distance_metres": round(distance, 1),
                "rayon_autorise": site.rayon_metres, "valide": gps_ok}

    if not gps_ok:
        creer_alerte("gps_invalide", user.id, site.id,
                     f"{user.nom} tente de pointer hors zone ({round(distance)}m du site {site.nom})")
        db.session.commit()
        return jsonify({
            "error": f"Position GPS non valide. Vous êtes à {round(distance)}m du site (max {site.rayon_metres}m).",
            "gps": gps_info
        }), 400

    # ── Résolution de la ronde (optionnelle) ──
    # Un QR de ronde transporte un jeton ; un QR de site n'en a pas. La présence
    # d'un jeton force le type « ronde » et active le contrôle d'intervalle.
    ronde = None
    ronde_ref = data.get('ronde_token') or data.get('ronde_id')
    if ronde_ref:
        ronde = Ronde.query.filter_by(token=ronde_ref, site_id=site.id).first()
        if ronde is None:
            ronde = Ronde.query.filter_by(id=ronde_ref, site_id=site.id).first()
        if ronde is None or not ronde.actif:
            return jsonify({"error": "Ronde introuvable ou inactive pour ce site"}), 404

    # ── Photo de preuve (optionnelle, obligatoire côté UI pour les rondes) ──
    photo_clean, photo_err = _clean_photo_input(data.get('photo'))
    if photo_err:
        return jsonify({"error": photo_err}), 400

    # ── Vérification horaire ──
    maintenant = datetime.now(timezone.utc).astimezone()
    h, m = map(int, site.heure_debut.split(':'))
    heure_prevue = maintenant.replace(hour=h, minute=m, second=0, microsecond=0)
    retard_arrivee = int((maintenant - heure_prevue).total_seconds() / 60)
    ts_naif = maintenant.replace(tzinfo=None)

    type_pointage = 'ronde' if ronde else data.get('type', 'arrivee')
    if type_pointage not in ('arrivee', 'ronde', 'depart'):
        return jsonify({"error": "Type de pointage invalide"}), 400

    statut = "a_l_heure"
    retard_minutes = 0
    if type_pointage == 'arrivee' and retard_arrivee > LATE_THRESHOLD_MIN:
        statut = "retard"
        retard_minutes = retard_arrivee
        creer_alerte("retard", user.id, site.id,
                     f"RETARD: {user.nom} a pointé {retard_arrivee}min après l'heure prévue sur {site.nom}")

    # ── Contrôle d'intervalle entre rondes successives ──
    # On compare avec le dernier pointage « ronde » du même agent sur le même site :
    #   • trop tôt (< délai min)  → refus (l'agent doit patienter) + alerte ;
    #   • trop tard (> délai max) → pointage accepté mais marqué en retard + alerte.
    if ronde:
        derniere = (Pointage.query
                    .filter(Pointage.agent_id == user.id,
                            Pointage.site_id == site.id,
                            Pointage.ronde_id == ronde.id,
                            Pointage.type == 'ronde')
                    .order_by(Pointage.timestamp.desc()).first())
        if derniere is not None:
            ecoule = (ts_naif - derniere.timestamp).total_seconds() / 60.0
            if ecoule < ronde.delai_min_minutes:
                creer_alerte("ronde_intervalle", user.id, site.id,
                             f"{user.nom} a pointé la ronde « {ronde.nom} » trop tôt "
                             f"({int(ecoule)}min, minimum {ronde.delai_min_minutes}min) sur {site.nom}")
                db.session.commit()
                return jsonify({
                    "error": (f"Ronde trop précoce : respectez un délai minimal de "
                              f"{ronde.delai_min_minutes} min entre deux passages."),
                    "ronde": ronde.to_dict()
                }), 400
            if ronde.delai_max_minutes and ecoule > ronde.delai_max_minutes:
                statut = "retard"
                retard_minutes = int(ecoule - ronde.delai_max_minutes)
                creer_alerte("ronde_intervalle", user.id, site.id,
                             f"{user.nom} a dépassé le délai maximal de la ronde « {ronde.nom} » "
                             f"({int(ecoule)}min, maximum {ronde.delai_max_minutes}min) sur {site.nom}")

    pointage = Pointage(
        id=uuid.uuid4().hex[:16],
        agent_id=user.id, agent_nom=user.nom,
        site_id=site.id, site_nom=site.nom,
        type=type_pointage, statut=statut,
        timestamp=ts_naif,
        latitude=lat_agent, longitude=lon_agent,
        distance_metres=round(distance, 1),
        retard_minutes=max(0, retard_minutes),
        ronde_id=ronde.id if ronde else None,
        ronde_nom=ronde.nom if ronde else None,
        photo_data=photo_clean,
    )
    db.session.add(pointage)
    db.session.commit()

    return jsonify({
        "success": True,
        "pointage": pointage.to_dict(),
        "gps": gps_info,
        "message": (f"Ronde « {ronde.nom} » enregistrée — {site.nom}"
                    if ronde else f"Pointage enregistré — {site.nom}")
    })

@app.route('/api/pointages', methods=['GET'])
@auth_required
def get_pointages():
    user = g.user
    q = Pointage.query
    if user.role == 'agent':
        q = q.filter(Pointage.agent_id == user.id)
    date_filtre = request.args.get('date')
    if date_filtre and re.match(r'^\d{4}-\d{2}-\d{2}$', date_filtre):
        try:
            d0 = datetime.strptime(date_filtre, '%Y-%m-%d')
            d1 = d0 + timedelta(days=1)
            q = q.filter(Pointage.timestamp >= d0, Pointage.timestamp < d1)
        except ValueError:
            pass
    rows = q.order_by(Pointage.timestamp.desc()).limit(100).all()
    return jsonify([p.to_dict() for p in rows])

# ─────────────── ALERTES ───────────────

@app.route('/api/alertes', methods=['GET'])
@role_required('superviseur')
def get_alertes():
    rows = Alerte.query.order_by(Alerte.timestamp.desc()).limit(50).all()
    return jsonify([a.to_dict() for a in rows])

@app.route('/api/alertes/<alerte_id>/lue', methods=['PUT'])
@role_required('superviseur')
def marquer_lue(alerte_id):
    a = db.session.get(Alerte, alerte_id)
    if not a:
        return jsonify({"error": "Alerte introuvable"}), 404
    a.lue = True
    db.session.commit()
    return jsonify({"ok": True})

# ─────────────── AGENTS ───────────────

@app.route('/api/agents', methods=['GET'])
@role_required('superviseur')
def get_agents():
    agents = User.query.filter(User.role == 'agent').order_by(User.nom).all()
    return jsonify([a.to_dict(include_sites=True) for a in agents])

@app.route('/api/agents', methods=['POST'])
@role_required('superviseur')
def create_agent():
    data = request.get_json(silent=True) or {}
    nom = (data.get('nom') or '').strip()
    email = (data.get('email') or '').strip().lower()
    telephone = (data.get('telephone') or '').strip()
    pwd = data.get('password') or ''
    if not nom:
        return jsonify({"error": "Nom requis"}), 400
    if not is_valid_email(email):
        return jsonify({"error": "Adresse email invalide"}), 400
    if User.query.filter_by(email=email).first():
        return jsonify({"error": "Email déjà utilisé"}), 409
    generated = False
    if not pwd:
        pwd = generate_strong_password()
        generated = True
    if len(pwd) < 8:
        return jsonify({"error": "Mot de passe trop court (minimum 8 caractères)"}), 400
    count = User.query.filter_by(role='agent').count()
    agent = User(
        id="AGT" + str(count + 1).zfill(3),
        nom=nom, email=email, telephone=telephone,
        password_hash=generate_password_hash(pwd),
        role='agent', actif=bool(data.get('actif', True)),
    )
    db.session.add(agent)
    db.session.commit()
    payload = agent.to_dict(include_sites=True)
    # Le mot de passe en clair n'est retourné qu'une seule fois, et uniquement s'il a été généré.
    if generated:
        payload['password_genere'] = pwd
    return jsonify(payload), 201

@app.route('/api/agents/<agent_id>', methods=['PUT'])
@role_required('superviseur')
def update_agent(agent_id):
    agent = db.session.get(User, agent_id)
    if not agent or agent.role != 'agent':
        return jsonify({"error": "Agent introuvable"}), 404
    data = request.get_json(silent=True) or {}
    if 'nom' in data:
        nom = (data.get('nom') or '').strip()
        if not nom:
            return jsonify({"error": "Nom invalide"}), 400
        agent.nom = nom
    if 'email' in data:
        new_email = (data.get('email') or '').strip().lower()
        if not is_valid_email(new_email):
            return jsonify({"error": "Adresse email invalide"}), 400
        clash = User.query.filter(User.email == new_email, User.id != agent.id).first()
        if clash:
            return jsonify({"error": "Email déjà utilisé"}), 409
        agent.email = new_email
    if 'telephone' in data:
        agent.telephone = (data.get('telephone') or '').strip()
    if 'password' in data and data['password']:
        if len(data['password']) < 8:
            return jsonify({"error": "Mot de passe trop court"}), 400
        agent.password_hash = generate_password_hash(data['password'])
    if 'actif' in data:
        agent.actif = bool(data['actif'])
    db.session.commit()
    return jsonify(agent.to_dict(include_sites=True))

@app.route('/api/agents/<agent_id>/actif', methods=['PATCH'])
@role_required('superviseur')
def toggle_agent_actif(agent_id):
    agent = db.session.get(User, agent_id)
    if not agent or agent.role != 'agent':
        return jsonify({"error": "Agent introuvable"}), 404
    data = request.get_json(silent=True) or {}
    agent.actif = bool(data.get('actif', not agent.actif))
    db.session.commit()
    return jsonify(agent.to_dict(include_sites=True))

# ─────────────── TABLEAU DE BORD ───────────────

@app.route('/api/dashboard', methods=['GET'])
@role_required('superviseur')
def dashboard():
    today = datetime.now().date()
    d0 = datetime.combine(today, datetime.min.time())
    d1 = d0 + timedelta(days=1)
    pointages_today = Pointage.query.filter(
        Pointage.timestamp >= d0, Pointage.timestamp < d1
    ).order_by(Pointage.timestamp.desc()).all()
    agents_presences = {p.agent_id for p in pointages_today if p.type == 'arrivee'}
    total_actifs = User.query.filter(User.role == 'agent', User.actif.is_(True)).count()
    retards = [p for p in pointages_today if p.statut == 'retard']
    alertes_non_lues = Alerte.query.filter_by(lue=False).count()
    sites_actifs = Site.query.filter_by(actif=True).count()
    alertes_recent = Alerte.query.order_by(Alerte.timestamp.desc()).limit(5).all()
    return jsonify({
        "presents": len(agents_presences),
        "absents": max(0, total_actifs - len(agents_presences)),
        "total_agents": total_actifs,
        "retards": len(retards),
        "sites_actifs": sites_actifs,
        "alertes_non_lues": alertes_non_lues,
        "pointages_recent": [p.to_dict() for p in pointages_today[:10]],
        "alertes_recent": [a.to_dict() for a in alertes_recent],
    })

# ─────────────── QR CODE & AFFICHE PDF ───────────────

def _build_qr_png(site, box_size=10):
    """Génère le PNG du QR Code d'un site et retourne un BytesIO."""
    import qrcode, io
    payload = json.dumps({"site_id": site.id, "nom": site.nom, "v": "1"})
    qr = qrcode.QRCode(version=1, box_size=box_size, border=4,
                       error_correction=qrcode.constants.ERROR_CORRECT_H)
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#1a3a6b", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    buf.seek(0)
    return buf

def _build_ronde_qr_png(ronde, box_size=10):
    """Génère le PNG du QR Code d'une ronde et retourne un BytesIO.

    Le QR encode le jeton de la ronde : c'est ce jeton (et non l'id) qui est
    résolu côté /api/pointage pour activer le contrôle d'intervalle."""
    import qrcode, io
    payload = json.dumps({"site_id": ronde.site_id, "ronde_token": ronde.token,
                          "nom": ronde.nom, "v": "1"})
    qr = qrcode.QRCode(version=1, box_size=box_size, border=4,
                       error_correction=qrcode.constants.ERROR_CORRECT_H)
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#1a3a6b", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    buf.seek(0)
    return buf

def _build_affiche_pdf(site):
    """Génère l'affiche A4 PDF du site et retourne un BytesIO."""
    import io
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import cm
    from reportlab.pdfgen import canvas as rlcanvas
    from reportlab.lib.utils import ImageReader

    qr_buf = _build_qr_png(site, box_size=12)
    pdf_buf = io.BytesIO()
    w, h = A4
    c = rlcanvas.Canvas(pdf_buf, pagesize=A4)

    # Fond header
    c.setFillColorRGB(0.1, 0.22, 0.42)
    c.rect(0, h - 6*cm, w, 6*cm, fill=1, stroke=0)
    # Titre
    c.setFillColorRGB(1, 1, 1)
    c.setFont("Helvetica-Bold", 22)
    c.drawCentredString(w/2, h - 2.5*cm, "CONTRÔLE DE PRÉSENCE")
    c.setFont("Helvetica", 14)
    c.drawCentredString(w/2, h - 3.5*cm, "AGENT DE SÉCURITÉ")
    c.setFont("Helvetica-Bold", 11)
    c.setFillColorRGB(0.8, 0.9, 1.0)
    c.drawCentredString(w/2, h - 4.8*cm, "SHADOW SECURITY — SYSTÈME DE SURVEILLANCE")
    # Nom du site
    c.setFillColorRGB(0.1, 0.22, 0.42)
    c.setFont("Helvetica-Bold", 20)
    c.drawCentredString(w/2, h - 8*cm, site.nom.upper())
    c.setFont("Helvetica", 12)
    c.setFillColorRGB(0.3, 0.3, 0.3)
    c.drawCentredString(w/2, h - 9.2*cm, site.adresse or '')
    # QR Code
    qr_size = 8*cm
    qr_x = (w - qr_size) / 2
    qr_y = h - 18.5*cm
    c.setFillColorRGB(0.96, 0.97, 0.99)
    c.roundRect(qr_x - 0.7*cm, qr_y - 0.7*cm, qr_size + 1.4*cm, qr_size + 1.4*cm, 0.3*cm, fill=1, stroke=0)
    c.drawImage(ImageReader(qr_buf), qr_x, qr_y, width=qr_size, height=qr_size)
    # Instructions
    c.setFillColorRGB(0.1, 0.22, 0.42)
    c.setFont("Helvetica-Bold", 13)
    c.drawCentredString(w/2, h - 19.8*cm, "COMMENT POINTER ?")
    instructions = [
        "1. Ouvrez l'application Shadow Security",
        "2. Activez votre GPS (localisation)",
        "3. Appuyez sur « Scanner QR Code »",
        "4. Pointez vers ce code — votre présence est enregistrée"
    ]
    c.setFont("Helvetica", 11)
    c.setFillColorRGB(0.2, 0.2, 0.2)
    for i, inst in enumerate(instructions):
        c.drawCentredString(w/2, h - (21.2 + i*0.8)*cm, inst)
    # Infos site
    c.setFillColorRGB(0.95, 0.95, 0.95)
    c.rect(1.5*cm, 1.5*cm, w - 3*cm, 3.5*cm, fill=1, stroke=0)
    c.setFont("Helvetica-Bold", 10)
    c.setFillColorRGB(0.4, 0.4, 0.4)
    c.drawString(2*cm, 4.3*cm, f"Code site : {site.id}")
    c.drawString(2*cm, 3.6*cm, f"Horaires : {site.heure_debut} — {site.heure_fin}")
    c.drawString(2*cm, 2.9*cm, f"Rayon GPS : {site.rayon_metres}m")
    c.drawString(2*cm, 2.2*cm, f"Généré le : {datetime.now().strftime('%d/%m/%Y à %H:%M')}")
    c.setFont("Helvetica-Bold", 9)
    c.setFillColorRGB(0.6, 0.2, 0.1)
    c.drawCentredString(w/2, 1*cm, "Ce document est confidentiel — usage exclusif du personnel autorisé")

    c.save()
    pdf_buf.seek(0)
    return pdf_buf

@app.route('/api/sites/<site_id>/qrcode', methods=['GET'])
@auth_required
def gen_qrcode(site_id):
    site = db.session.get(Site, site_id)
    if not site:
        return jsonify({"error": "Site introuvable"}), 404
    return send_file(_build_qr_png(site), mimetype='image/png',
                     download_name=f'QR_{site_id}.png')

@app.route('/api/rondes/<ronde_id>/qrcode', methods=['GET'])
@auth_required
def gen_ronde_qrcode(ronde_id):
    ronde = db.session.get(Ronde, ronde_id)
    if not ronde:
        return jsonify({"error": "Ronde introuvable"}), 404
    return send_file(_build_ronde_qr_png(ronde), mimetype='image/png',
                     download_name=f'QR_{ronde_id}.png')

@app.route('/api/pointages/<pointage_id>/photo', methods=['GET'])
@auth_required
def get_pointage_photo(pointage_id):
    """Sert la photo de preuve d'un pointage. Un agent ne peut voir que ses
    propres preuves ; le superviseur voit tout."""
    p = db.session.get(Pointage, pointage_id)
    if not p or not p.photo_data:
        return jsonify({"error": "Preuve introuvable"}), 404
    if g.user.role == 'agent' and p.agent_id != g.user.id:
        return jsonify({"error": "Accès refusé"}), 403
    raw, mime = _decode_data_url(p.photo_data)
    if raw is None:
        return jsonify({"error": "Preuve illisible"}), 404
    return send_file(io.BytesIO(raw), mimetype=mime or 'image/jpeg',
                     download_name=f'preuve_{pointage_id}.jpg')

@app.route('/api/sites/<site_id>/affiche-pdf', methods=['GET'])
@auth_required
def gen_affiche_pdf(site_id):
    site = db.session.get(Site, site_id)
    if not site:
        return jsonify({"error": "Site introuvable"}), 404
    return send_file(_build_affiche_pdf(site), mimetype='application/pdf',
                     as_attachment=True, download_name=f'Affiche_QR_{site_id}.pdf')

# ─── Liens signés courts pour partage (sans token JWT dans l'URL) ───

@app.route('/api/sites/<site_id>/share-link', methods=['POST'])
@role_required('superviseur')
def create_affiche_share_link(site_id):
    site = db.session.get(Site, site_id)
    if not site:
        return jsonify({"error": "Site introuvable"}), 404
    token = make_resource_token('affiche', site.id, g.user.id)
    return jsonify({
        "url": request.host_url.rstrip('/') + f"/dl/affiche/{token}",
        "expire_dans_secondes": RESOURCE_LINK_TTL
    })

@app.route('/dl/affiche/<token>', methods=['GET'])
def download_signed_affiche(token):
    data, err = verify_resource_token(token, 'affiche')
    if not data:
        return jsonify({"error": err or "Lien invalide"}), 403
    site = db.session.get(Site, data.get('r'))
    if not site:
        return jsonify({"error": "Site introuvable"}), 404
    return send_file(_build_affiche_pdf(site), mimetype='application/pdf',
                     as_attachment=True, download_name=f'Affiche_QR_{site.id}.pdf')

# ─────────────── INITIALISATION / MIGRATION ───────────────

def _migrate_schema():
    """Ajoute les colonnes rondes/photo aux bases SQLite existantes.

    `create_all()` crée les tables manquantes mais n'altère jamais une table
    déjà présente : on ajoute donc à la main les colonnes récentes de `pointages`
    si elles manquent (ALTER TABLE ADD COLUMN est sûr et idempotent ici)."""
    insp = sqla_inspect(db.engine)
    if 'pointages' not in insp.get_table_names():
        return
    existing = {c['name'] for c in insp.get_columns('pointages')}
    ajouts = {
        'ronde_id': "ALTER TABLE pointages ADD COLUMN ronde_id VARCHAR(32)",
        'ronde_nom': "ALTER TABLE pointages ADD COLUMN ronde_nom VARCHAR(120)",
        'photo_data': "ALTER TABLE pointages ADD COLUMN photo_data TEXT",
    }
    with db.engine.begin() as conn:
        for col, ddl in ajouts.items():
            if col not in existing:
                conn.execute(text(ddl))

def _ensure_admin_account():
    """Garantit l'existence du compte administrateur permanent (rôle superviseur)."""
    admin = User.query.filter_by(email=ADMIN_EMAIL).first()
    if admin:
        # Réaligne le compte existant sur la configuration (mot de passe, rôle, état).
        admin.role = 'superviseur'
        admin.actif = True
        admin.password_hash = generate_password_hash(ADMIN_PASSWORD)
        db.session.commit()
        return
    db.session.add(User(id='ADMIN001', nom=ADMIN_NOM, email=ADMIN_EMAIL,
                        password_hash=generate_password_hash(ADMIN_PASSWORD),
                        role='superviseur', telephone='', actif=True))
    db.session.commit()

def _clear_agents():
    """Vide la table des agents : les agents seront ajoutés manuellement.

    Ne s'exécute pas en mode démo (tests) afin de préserver les données de
    démonstration attendues par la suite de tests."""
    if SEED_DEMO_DATA:
        return
    agents = User.query.filter_by(role='agent').all()
    if not agents:
        return
    for ag in agents:
        db.session.delete(ag)
    db.session.commit()
    print(f"🧹 {len(agents)} agent(s) supprimé(s) — ajout manuel attendu")

def _init_demo_data():
    """Initialise la base : compte admin permanent, puis données de démo si activées.

    En production (défaut) la base ne contient que le compte administrateur et
    aucun agent. Les données de démonstration ne sont injectées que lorsque
    SECUREPRESENCE_SEED_DEMO=1 (utilisé par la suite de tests)."""
    _ensure_admin_account()
    _clear_agents()
    if not SEED_DEMO_DATA:
        return
    if User.query.filter(User.role == 'agent').count():
        return
    demo_users = [
        ("SUP001", "Kouassi Jean-Pierre", "superviseur@securite.ci", "super123", "superviseur", "+22507000001"),
        ("AGT001", "Koné Mamadou",        "kone@securite.ci",         "agent123", "agent",       "+22507000002"),
        ("AGT002", "Traoré Aminata",      "traore@securite.ci",       "agent123", "agent",       "+22507000003"),
        ("AGT003", "Diallo Ibrahim",      "diallo@securite.ci",       "agent123", "agent",       "+22507000004"),
        ("AGT004", "Ouédraogo Fatou",     "ouedraogo@securite.ci",    "agent123", "agent",       "+22507000005"),
    ]
    for uid, nom, email, pwd, role, tel in demo_users:
        if User.query.filter_by(email=email).first():
            continue
        db.session.add(User(id=uid, nom=nom, email=email,
                            password_hash=generate_password_hash(pwd),
                            role=role, telephone=tel, actif=True))
    demo_sites = [
        ("SITE_BANQ", "Banque Centrale",           "Bd de la République, Abidjan",
         5.3484, -4.0024, 100, "07:00", "19:00", ["AGT001", "AGT002"]),
        ("SITE_PORT", "Port de San-Pédro",         "Zone portuaire, San-Pédro",
         4.7417, -6.6362, 200, "06:00", "18:00", ["AGT003"]),
        ("SITE_CENT", "Centre Commercial Étoile",  "Quartier Étoile, Abidjan",
         5.3554, -3.9980, 150, "08:00", "20:00", ["AGT004"]),
    ]
    db.session.flush()
    for sid, nom, adr, lat, lon, ray, hd, hf, agents_ids in demo_sites:
        if db.session.get(Site, sid):
            continue
        site = Site(id=sid, nom=nom, adresse=adr, latitude=lat, longitude=lon,
                    rayon_metres=ray, actif=True, heure_debut=hd, heure_fin=hf)
        db.session.add(site)
        for aid in agents_ids:
            ag = db.session.get(User, aid)
            if ag:
                site.agents.append(ag)
    db.session.commit()

def _migrate_from_json():
    """Importe l'ancien db.json vers SQLite si la base SQL est vide et le JSON existe.
    Les mots de passe SHA-256 hérités ne sont pas convertibles : les comptes importés
    se voient assigner un mot de passe temporaire imprimé dans la console."""
    legacy_path = os.path.join('data', 'db.json')
    if not os.path.exists(legacy_path) or User.query.count():
        return
    try:
        with open(legacy_path, 'r', encoding='utf-8') as f:
            legacy = json.load(f)
    except (OSError, json.JSONDecodeError):
        return
    print("🔄 Migration db.json → SQLite en cours…")
    temp_passwords = {}
    for u in legacy.get('users', []):
        temp = generate_strong_password(10)
        temp_passwords[u['email']] = temp
        db.session.add(User(
            id=u['id'], nom=u['nom'], email=u['email'].lower(),
            password_hash=generate_password_hash(temp),
            role=u.get('role', 'agent'),
            telephone=u.get('telephone', ''), actif=bool(u.get('actif', True))))
    db.session.flush()
    for s in legacy.get('sites', []):
        site = Site(id=s['id'], nom=s['nom'], adresse=s.get('adresse', ''),
                    latitude=float(s['latitude']), longitude=float(s['longitude']),
                    rayon_metres=int(s.get('rayon_metres', 100)),
                    actif=bool(s.get('actif', True)),
                    heure_debut=s.get('heure_debut', '08:00'),
                    heure_fin=s.get('heure_fin', '18:00'))
        for aid in s.get('agents_assignes', []):
            ag = db.session.get(User, aid)
            if ag:
                site.agents.append(ag)
        db.session.add(site)
    for p in legacy.get('pointages', []):
        try:
            ts = datetime.fromisoformat(p['timestamp'])
            if ts.tzinfo:
                ts = ts.astimezone().replace(tzinfo=None)
        except (ValueError, KeyError):
            continue
        db.session.add(Pointage(
            id=p.get('id', uuid.uuid4().hex[:16]),
            agent_id=p['agent_id'], agent_nom=p.get('agent_nom', ''),
            site_id=p['site_id'], site_nom=p.get('site_nom', ''),
            type=p.get('type', 'arrivee'), statut=p.get('statut', 'a_l_heure'),
            timestamp=ts, latitude=float(p.get('latitude', 0)),
            longitude=float(p.get('longitude', 0)),
            distance_metres=float(p.get('distance_metres', 0)),
            retard_minutes=int(p.get('retard_minutes', 0))))
    for a in legacy.get('alertes', []):
        try:
            ts = datetime.fromisoformat(a['timestamp'])
            if ts.tzinfo:
                ts = ts.astimezone().replace(tzinfo=None)
        except (ValueError, KeyError):
            ts = datetime.now()
        db.session.add(Alerte(
            id=a.get('id', uuid.uuid4().hex[:16]),
            type=a.get('type', 'info'), agent_id=a.get('agent_id'),
            site_id=a.get('site_id'), message=a.get('message', ''),
            timestamp=ts, lue=bool(a.get('lue', False))))
    db.session.commit()
    print(f"   ✓ {len(temp_passwords)} comptes migrés. Mots de passe temporaires :")
    for email, pwd in temp_passwords.items():
        print(f"     {email} → {pwd}")
    print("   ⚠️  Les hash SHA-256 hérités n'étaient pas réversibles ; communiquez ces")
    print("       mots de passe aux utilisateurs et invitez-les à les changer.")
    # Met de côté l'ancien fichier
    try:
        os.replace(legacy_path, legacy_path + '.migrated')
    except OSError:
        pass

# ─────────────── STATIC ───────────────

@app.route('/', defaults={'path': ''})
@app.route('/<path:path>')
def serve(path):
    if path and os.path.exists(os.path.join('static', path)):
        return send_from_directory('static', path)
    return send_from_directory('templates', 'index.html')

# ─────────────── ERROR HANDLERS ───────────────

@app.errorhandler(404)
def _h404(_):
    if request.path.startswith('/api/'):
        return jsonify({"error": "Ressource introuvable"}), 404
    return send_from_directory('templates', 'index.html')

@app.errorhandler(500)
def _h500(_):
    db.session.rollback()
    return jsonify({"error": "Erreur interne"}), 500

# ─────────────── EN-TÊTES DE SÉCURITÉ ───────────────
# CSP autorise les CDN utilisés par index.html (Google Fonts, FontAwesome, html5-qrcode).
_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://unpkg.com https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com; "
    "font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com; "
    "img-src 'self' data: blob:; "
    "media-src 'self' blob:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

@app.after_request
def _security_headers(resp):
    resp.headers.setdefault('Content-Security-Policy', _CSP)
    resp.headers.setdefault('X-Content-Type-Options', 'nosniff')
    resp.headers.setdefault('X-Frame-Options', 'DENY')
    resp.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    resp.headers.setdefault('Permissions-Policy', 'camera=(self), geolocation=(self), microphone=()')
    # Empêche les navigateurs de servir une vieille copie d'index.html (ou de
    # toute réponse JSON) après un déploiement : sans ça, l'utilisateur reste
    # bloqué sur l'ancien bundle JS jusqu'à un Ctrl+F5.
    ct = (resp.mimetype or '').lower()
    if ct.startswith('text/html') or ct == 'application/json':
        resp.headers['Cache-Control'] = 'no-store, must-revalidate'
        resp.headers['Pragma'] = 'no-cache'
    return resp

# ─────────────── BOOTSTRAP ───────────────

with app.app_context():
    db.create_all()
    _migrate_schema()
    _migrate_from_json()
    _init_demo_data()

if __name__ == '__main__':
    debug_mode = os.environ.get('SECUREPRESENCE_DEBUG', '0') == '1'
    print("\n✅ Shadow Security démarré sur http://localhost:5000")
    print(f"   Admin : {ADMIN_EMAIL}")
    if SEED_DEMO_DATA:
        print("   (données de démonstration actives — SECUREPRESENCE_SEED_DEMO=1)")
    if not debug_mode:
        print("   (mode debug désactivé — exporter SECUREPRESENCE_DEBUG=1 pour l'activer)\n")
    else:
        print("   ⚠️  MODE DEBUG ACTIF — à n'utiliser qu'en développement local\n")
    app.run(debug=debug_mode, port=5000, host='0.0.0.0')
