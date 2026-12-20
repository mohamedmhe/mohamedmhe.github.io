"""Synchronise les courses Strava dans courses/data.enc.json (chiffré avec le code d'accès de la page).

Variables d'environnement : PAGE_CODE, STRAVA_CLIENT_ID, STRAVA_CLIENT_SECRET, et AUTH_CODE (premier lancement seulement).
"""
import base64, datetime as dt, json, math, os, sys, urllib.parse, urllib.request
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ROOT = os.path.join(os.path.dirname(__file__), '..', '..', 'courses')
DATA, TOKEN = os.path.join(ROOT, 'data.enc.json'), os.path.join(ROOT, 'strava.enc.json')
PW = os.environ['PAGE_CODE'].strip().encode()
ITER = 600000
PLACES = [('Grenoble', 45.19, 5.72, 25), ('Warwick', 52.38, -1.56, 25), ('Genève', 46.20, 6.15, 30), ('Strasbourg', 48.58, 7.75, 25),
          ('Monastir', 35.77, 10.83, 40), ('Paris', 48.857, 2.352, 12), ('Île-de-France', 48.80, 2.40, 60), ('Moirans', 45.33, 5.57, 15)]


def key(salt):
    return PBKDF2HMAC(hashes.SHA256(), 32, salt, ITER).derive(PW)


def load(path):
    b = json.load(open(path))
    d = lambda s: base64.b64decode(s)
    return json.loads(AESGCM(key(d(b['salt']))).decrypt(d(b['iv']), d(b['ct']), None))


def save(path, obj):
    salt, iv = os.urandom(16), os.urandom(12)
    ct = AESGCM(key(salt)).encrypt(iv, json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode(), None)
    e = lambda b: base64.b64encode(b).decode()
    json.dump({'salt': e(salt), 'iv': e(iv), 'iter': ITER, 'ct': e(ct)}, open(path, 'w'))


def http(url, data=None, tok=None):
    req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode() if data else None)
    if tok:
        req.add_header('Authorization', 'Bearer ' + tok)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def place(lat, lon):
    best = None
    for name, a, b, rad in PLACES:
        d = math.hypot((lat - a) * 111, (lon - b) * 111 * math.cos(math.radians(a)))
        if d <= rad and (best is None or d < best[0]):
            best = (d, name)
    return best[1] if best else 'Autre'


def simp(pts, eps):
    if len(pts) < 3:
        return pts
    a, b = pts[0], pts[-1]
    dm, i0 = 0, 0
    for i in range(1, len(pts) - 1):
        p = pts[i]
        dx, dy = b[0] - a[0], b[1] - a[1]
        L = math.hypot(dx, dy) or 1e-12
        d = abs(dy * p[0] - dx * p[1] + b[0] * a[1] - b[1] * a[0]) / L
        if d > dm:
            dm, i0 = d, i
    if dm > eps:
        return simp(pts[:i0 + 1], eps)[:-1] + simp(pts[i0:], eps)
    return [a, b]


def weight_at(weights, t):
    W = sorted((dt.datetime.strptime(w[0], '%Y-%m-%d'), w[1]) for w in weights)
    same = [w for w in W if w[0].date() == t.date()]
    if same:
        return same[-1][1], 'pesée du jour'
    prev = [w for w in W if w[0] <= t]
    nxt = [w for w in W if w[0] > t]
    p, n = (prev[-1] if prev else None), (nxt[0] if nxt else None)
    if p and n and (n[0] - p[0]).days <= 45:
        return round(p[1] + (n[1] - p[1]) * ((t - p[0]) / (n[0] - p[0])), 1), 'estimé entre deux pesées'
    c = min([x for x in (p, n) if x], key=lambda x: abs((x[0] - t).days), default=None)
    if c and abs((c[0] - t).days) <= 21:
        return round(c[1], 1), f'pesée du {c[0]:%d/%m/%Y}'
    return None, None


def build(act, streams, detail):
    start = dt.datetime.strptime(act['start_date_local'][:19], '%Y-%m-%dT%H:%M:%S')
    end = start + dt.timedelta(seconds=act['elapsed_time'])
    km = act['distance'] / 1000
    mn = act['moving_time'] / 60
    r = dict(id=start.strftime('%Y-%m-%d %H:%M'), date=start.strftime('%Y-%m-%d'), time=start.strftime('%H:%M'), end=end.strftime('%H:%M'),
             km=round(km, 2), min=round(mn, 1), pace=round(mn / km, 2), kcal=round(detail.get('calories') or 0) or None,
             route=[], gain=None, loss=None, prof=[], strava=act['id'])
    ll = streams.get('latlng', {}).get('data') or []
    if len(ll) > 1:
        r['route'] = [[round(a, 5), round(b, 5)] for a, b in simp([tuple(p) for p in ll], 0.00004)]
        r['place'] = place(*ll[0])
    else:
        r['place'] = 'Sans GPS'
    alt = streams.get('altitude', {}).get('data') or []
    dist = streams.get('distance', {}).get('data') or []
    tim = streams.get('time', {}).get('data') or []
    if len(alt) > 5 and len(alt) == len(dist) == len(tim):
        sm = [sum(alt[max(0, i - 2):i + 3]) / len(alt[max(0, i - 2):i + 3]) for i in range(len(alt))]
        nxt = 0
        for i, d in enumerate(dist):
            if d >= nxt:
                r['prof'].append([round(d / 1000, 3), round(sm[i], 1), round(tim[i])])
                nxt += 50
        if r['prof'][-1][0] < round(dist[-1] / 1000, 3):
            r['prof'].append([round(dist[-1] / 1000, 3), round(sm[-1], 1), round(tim[-1])])
        a = [p[1] for p in r['prof']]
        g = l = 0
        ref = a[0]
        for v in a[1:]:
            if v - ref >= 3:
                g += v - ref; ref = v
            elif ref - v >= 3:
                l += ref - v; ref = v
        r['gain'], r['loss'] = round(g), round(l)
    return r


def main():
    cid, sec = os.environ['STRAVA_CLIENT_ID'].strip(), os.environ['STRAVA_CLIENT_SECRET'].strip()
    code = os.environ.get('AUTH_CODE', '').strip()
    state = load(TOKEN) if os.path.exists(TOKEN) else {}
    before = dict(state)
    if code:
        if 'code=' in code:
            code = urllib.parse.parse_qs(urllib.parse.urlparse(code).query)['code'][0]
        t = http('https://www.strava.com/oauth/token', dict(client_id=cid, client_secret=sec, code=code, grant_type='authorization_code'))
    elif state.get('refresh_token'):
        t = http('https://www.strava.com/oauth/token', dict(client_id=cid, client_secret=sec, refresh_token=state['refresh_token'], grant_type='refresh_token'))
    else:
        sys.exit("Pas encore connecté à Strava : lance le workflow à la main avec le code d'autorisation.")
    tok = t['access_token']
    state['refresh_token'] = t['refresh_token']

    data = load(DATA)
    runs, ids = data['runs'], {r['id'] for r in data['runs']}
    after = state.get('after', 0)
    newest = after
    added = 0
    page = 1
    while True:
        acts = http(f'https://www.strava.com/api/v3/athlete/activities?after={after}&per_page=100&page={page}', tok=tok)
        if not acts:
            break
        for a in acts:
            ts = int(dt.datetime.strptime(a['start_date'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=dt.timezone.utc).timestamp())
            newest = max(newest, ts)
            if a.get('sport_type', a.get('type')) not in ('Run', 'TrailRun', 'VirtualRun') or a.get('distance', 0) < 500:
                continue
            sid = a['start_date_local'][:16].replace('T', ' ')
            if sid in ids:
                continue
            st = http(f"https://www.strava.com/api/v3/activities/{a['id']}/streams?keys=latlng,altitude,distance,time&key_by_type=true", tok=tok)
            det = http(f"https://www.strava.com/api/v3/activities/{a['id']}", tok=tok)
            r = build(a, st, det)
            r['w'], r['wq'] = weight_at(data.get('weights', []), dt.datetime.strptime(r['id'], '%Y-%m-%d %H:%M'))
            runs.append(r)
            ids.add(r['id'])
            added += 1
        page += 1
    runs.sort(key=lambda r: r['id'])
    state['after'] = newest
    if state != before:
        save(TOKEN, state)
    if added:
        save(DATA, data)
    print(f'{added} nouvelle(s) course(s) ajoutée(s).')


if __name__ == '__main__':
    main()
