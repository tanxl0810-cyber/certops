# Interactive aTrust login. Only the picture and a one-use identifier leave the server.
import base64
import json
from datetime import timedelta
from http.cookies import SimpleCookie

import httpx
from sqlalchemy import delete, func, select

from . import atrust, lifecycle
from .db import ATrustTicket, Credential, LoginSession, now, utc
from .security import SafeError, audit, seal, unseal


def cleanup(db):
    db.execute(delete(ATrustTicket).where(ATrustTicket.expires_at <= now()))


def owner(db):
    session_hash = db.info.get('atrust_login')
    if not session_hash:
        raise SafeError('请重新登录 CertOps')
    return atrust.digest(['atrust', session_hash])


def credential_secret(row):
    secret = unseal(row.encrypted)
    if row.kind != 'atrust' or secret.get('auth_mode') != 'captcha':
        raise SafeError('请先在访问凭据选择「账号密码 + 图形验证码」')
    return secret


def cookie_header(api):
    cookies = SimpleCookie()
    for cookie in api.client.cookies.jar:
        cookies[cookie.name] = cookie.value
    header = cookies.output(header='', sep=';').strip()
    if not header:
        raise SafeError('aTrust 未建立登录会话，请检查设备认证策略')
    atrust.session_cookies(header)
    return header


def challenge(db, row):
    secret = credential_secret(row)
    lifecycle.lock(db)
    cleanup(db)
    who = owner(db)
    count = db.scalar(select(func.count()).select_from(ATrustTicket).where(
        ATrustTicket.credential_id == row.id, ATrustTicket.stage.in_(['challenge', 'used'])))
    if count >= 10:
        raise SafeError('验证码请求过于频繁，请稍后再试')
    for pending in db.scalars(select(ATrustTicket).where(ATrustTicket.owner == who,
            ATrustTicket.credential_id == row.id, ATrustTicket.stage == 'challenge')):
        pending.encrypted = ''
    ticket = ATrustTicket(credential_id=row.id, owner=who, revision=atrust.digest(row.encrypted),
                          stage='challenge', encrypted='', expires_at=now() + timedelta(seconds=60))
    db.add(ticket)
    db.commit()
    api = atrust.ATrust(secret)
    with api.connection() as client:
        api.client = client
        config = api.request('GET', '/api/v1/admin/getConfig')
        if str(config.get('appversion', '')).split('\n', 1)[0] != atrust.SUPPORTED_VERSION:
            raise SafeError('不支持此版本的 aTrust 登录流程')
        auth = api.request('GET', '/passport/v1/public/authConfig', params={'needTicket': 1})
        token = auth.get('security', {}).get('csrfToken')
        if not token or not auth.get('antiReplayRand') or 'auth/psw' not in auth.get('firstAuth', []):
            raise SafeError('设备未提供密码认证，请检查认证策略')
        try:
            with client.stream('GET', '/passport/v1/public/checkCode', params=atrust.PARAMS,
                               headers={'x-csrf-token': token}) as response:
                image = bytearray()
                for part in response.iter_bytes():
                    image.extend(part)
                    if len(image) > 262144:
                        raise SafeError('验证码图片超出大小限制')
                mime = response.headers.get('content-type', '').split(';')[0]
                signatures = {'image/jpeg': b'\xff\xd8\xff', 'image/png': b'\x89PNG\r\n\x1a\n'}
                if response.status_code != 200 or mime not in signatures or not image.startswith(signatures[mime]):
                    raise SafeError('未获取到有效验证码图片，请刷新')
        except httpx.HTTPError:
            raise SafeError('验证码加载失败，请检查管理端网络') from None
        ticket.expires_at = now() + timedelta(seconds=60)
        ticket.encrypted = seal({'cookies': cookie_header(api), 'auth': {k: auth.get(k) for k in
            ('security', 'antiReplayRand', 'firstAuth', 'pubKeyExp', 'pubKey', 'defaultDomain') if k in auth}})
        db.commit()
        return {'challenge_id': ticket.id, 'image': 'data:' + mime + ';base64,' +
                base64.b64encode(image).decode(), 'configured': bool(secret.get('password'))}


def authorize(db, row, user, identity, answer):
    secret = credential_secret(row)
    if not secret.get('password'):
        raise SafeError('请先编辑 aTrust 凭据，加密保存管理账号和密码')
    # The 2.5.16 point-selection widget uses a 272 x 192 canvas. Its lower
    # 32 pixels contain the instructions and are not selectable.
    if (not isinstance(answer, list) or len(answer) != 3 or
            any(not isinstance(p, list) or len(p) != 2 or not all(type(n) is int for n in p)
                or not (0 <= p[0] < 272 and 0 <= p[1] < 160) for p in answer)):
        raise SafeError('请按图片下方提示依次点选三个位置')
    proof = json.dumps({'coordinates': answer, 'width': 272, 'height': 192}, separators=(',', ':'))
    lifecycle.lock(db)
    who, revision = owner(db), atrust.digest(row.encrypted)
    ticket = db.scalar(select(ATrustTicket).where(ATrustTicket.id == identity,
        ATrustTicket.credential_id == row.id, ATrustTicket.owner == who,
        ATrustTicket.revision == revision, ATrustTicket.stage == 'challenge',
        ATrustTicket.expires_at > now()).with_for_update())
    if not ticket or not ticket.encrypted:
        raise SafeError('验证码失效或已使用，请刷新')
    attempts = db.scalar(select(func.count()).select_from(ATrustTicket).where(
        ATrustTicket.credential_id == row.id, ATrustTicket.stage == 'used', ATrustTicket.expires_at > now()))
    if attempts >= 3:
        raise SafeError('提交次数过多，请等待两分钟后再试')
    state = unseal(ticket.encrypted)
    ticket.stage, ticket.encrypted, ticket.expires_at = 'used', '', now() + timedelta(minutes=2)
    audit(db, user.username, 'atrust_login_attempt', row.id)
    db.commit()  # Consume before sending a password, even on failure or timeout.
    api = atrust.ATrust(secret)
    with api.connection() as client:
        api.client = client
        for name, value in atrust.session_cookies(state['cookies']).items():
            client.cookies.set(name, value, domain=client.base_url.host, path='/')
        result = api.password_login(state['auth'], proof)
        if not isinstance(result, dict) or result.get('nextService'):
            raise SafeError('设备要求进一步认证，本次授权已停止')
        config = api.request('GET', '/api/v1/admin/getConfig')
        token = config.get('security', {}).get('csrfToken')
        if not token or str(config.get('appversion', '')).split('\n', 1)[0] != atrust.SUPPORTED_VERSION:
            raise SafeError('登录未完成，请核对认证策略')
        client.headers['x-csrf-token'] = token
        count = len(api.certificates())
        encrypted = seal({'cookies': cookie_header(api), 'session': db.info['atrust_login']})
    db.refresh(row)
    if atrust.digest(row.encrypted) != revision or lifecycle.archived(db, Credential, row.id):
        raise SafeError('凭据已变更，请重新授权')
    grant = ATrustTicket(credential_id=row.id, owner=who, revision=revision, stage='grant',
                          encrypted=encrypted, expires_at=now() + timedelta(minutes=10))
    db.add(grant)
    audit(db, user.username, 'atrust_login_verified', row.id, certificates=count)
    db.commit()
    return {'ok': True, 'count': count, 'expires_at': grant.expires_at}


def access(db, row, *, job_grant=None):
    secret = unseal(row.encrypted)
    if secret.get('auth_mode') != 'captcha':
        return secret, None
    query = select(ATrustTicket).where(ATrustTicket.credential_id == row.id,
        ATrustTicket.stage == 'grant', ATrustTicket.revision == atrust.digest(row.encrypted),
        ATrustTicket.expires_at > now())
    if job_grant:
        query = query.where(ATrustTicket.id == job_grant)
    else:
        query = query.where(ATrustTicket.owner == owner(db))
    grant = db.scalar(query.order_by(ATrustTicket.expires_at.desc()).limit(1))
    if not grant:
        raise SafeError('请在 CertOps 点选 aTrust 图形验证码授权')
    state = unseal(grant.encrypted)
    login = db.get(LoginSession, state['session'])
    if not login or utc(login.expires_at) <= now():
        raise SafeError('CertOps 登录已失效，请重新授权')
    return {'auth_mode': 'session', 'base_url': secret['base_url'], 'manager_ca_pem': secret.get('manager_ca_pem'),
            'session_cookie': state['cookies']}, grant.id
