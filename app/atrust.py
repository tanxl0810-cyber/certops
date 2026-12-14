"""Version-scoped aTrust WEB application certificate HTTP adapter.

Only fixed, observed endpoints are supported. Users may authorize an existing
session; browser state is never extracted. Certificate replacement requires a sealed
CertOps preview approval and never runs from renewal/automatic deployment.
"""
import base64
import hashlib
import json
import re
import secrets
import ssl
import time
from collections import Counter
from contextlib import contextmanager
from http.cookies import CookieError, SimpleCookie
from urllib.parse import urlsplit

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from .certificates import cert_metadata, covers
from .db import now
from .security import SafeError, seal, unseal

SUPPORTED_VERSION = 'aTrust2.5.16'
BUILTIN = {'default', 'sm2sign', 'sm2enc'}
PARAMS = {'clientType': 'SDPBrowserClient', 'platform': 'Linux', 'lang': 'zh-CN'}
ENDPOINTS = {'/passport/v1/public/authConfig', '/passport/v1/auth/psw',
             '/passport/v1/auth/authCheck', '/passport/v1/auth/accessCheck',
             '/passport/v1/user/logout', '/api/v1/admin/getConfig',
             '/api/v1/cert/queryAll', '/api/v1/cert/view',
             '/api/v1/cert/queryCertUsage', '/api/v1/cert/update',
             '/api/v1/resource/queryAllResource'}


def origin(value):
    try:
        parts = urlsplit(str(value))
        if (parts.scheme != 'https' or not parts.hostname or parts.username or parts.password
                or parts.path not in ('', '/') or parts.query or parts.fragment
                or not 1 <= (parts.port or 443) <= 65535):
            raise ValueError()
    except ValueError:
        raise SafeError('aTrust 管理地址须为 HTTPS 源地址，例如 https://access.example.com:4433') from None
    return str(value).rstrip('/')


def identifier(value):
    value = str(value or '')
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', value) or value in BUILTIN:
        raise SafeError('请选择非内置的 aTrust WEB 应用证书对象 ID')
    return value


def validate_secret(secret):
    origin(secret.get('base_url', ''))
    mode = secret.get('auth_mode', 'password')
    if mode not in ('password', 'session', 'captcha'):
        raise SafeError('aTrust 认证方式不支持')
    if mode == 'session':
        session_cookies(secret.get('session_cookie'))
    elif mode != 'captcha' or secret.get('username') or secret.get('password'):
        if any(not isinstance(secret.get(k), str) or not secret[k] for k in ('username', 'password')):
            raise SafeError('请配置 aTrust 管理账号和密码')
        if len(secret['username']) > 160 or len(secret['password'].encode()) > 200:
            raise SafeError('aTrust 账号或密码超过支持长度')
    if secret.get('manager_ca_pem'):
        try:
            if not isinstance(secret['manager_ca_pem'], str):
                raise ValueError()
            ssl.create_default_context(cadata=secret['manager_ca_pem'])
        except (ssl.SSLError, ValueError):
            raise SafeError('aTrust 管理端 CA 证书无法解析') from None


def session_cookies(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 16000 or '\r' in value or '\n' in value:
        raise SafeError('请填写 aTrust 管理页面请求的 Cookie 值，不能包含换行')
    value = re.sub(r'^Cookie:\s*', '', value.strip(), flags=re.I)
    try:
        parsed = SimpleCookie()
        parsed.load(value)
        if not parsed:
            raise ValueError()
        return {name: morsel.value for name, morsel in parsed.items()}
    except (CookieError, ValueError):
        raise SafeError('aTrust 会话 Cookie 格式不正确，请复制请求头中的完整值') from None


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                    ensure_ascii=False).encode()).hexdigest()


class ATrust:
    def __init__(self, secret, *, transport=None):
        validate_secret(secret)
        self.secret = secret
        self.base_url = origin(secret['base_url'])
        self.transport = transport
        self.client = None
        self.version = ''

    def request(self, method, path, *, params=None, data=None, files=None):
        if path not in ENDPOINTS:
            raise SafeError('aTrust 接口不在允许列表中')
        try:
            with self.client.stream(method, path, params={**PARAMS, **(params or {})},
                                    json=data if files is None else None,
                                    data=data if files is not None else None, files=files) as response:
                if response.status_code in (401, 403):
                    raise SafeError('aTrust 登录失效或账号缺少 WEB 应用证书权限')
                if response.status_code != 200:
                    raise SafeError(f'aTrust HTTP {response.status_code}；请求已停止，未自动重发')
                body = bytearray()
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) > 2_000_000:
                        raise SafeError('aTrust 返回数据超过大小限制')
                value = json.loads(body)
        except (httpx.HTTPError, ValueError, TypeError):
            raise SafeError('aTrust 请求失败；请检查 HTTPS 信任、网络及账号。未自动重发请求') from None
        if not isinstance(value, dict) or value.get('code') != 0:
            if isinstance(value, dict) and (str(value.get('message', value.get('msg', ''))).startswith('GRAPH_CHECK_CODE_')
                    or isinstance(value.get('data'), dict) and value['data'].get('graphCheckCodeEnable')):
                raise SafeError('aTrust 需要有效的图形验证码，请使用「账号密码 + 图形验证码」并刷新验证码')
            code = value.get('code') if isinstance(value, dict) and isinstance(value.get('code'), int) else '格式异常'
            # Never echo remote bodies: these may include submitted PFX/passwords.
            raise SafeError(f'aTrust 接口返回错误（{code}）；如需验证码或二次认证，请先在平台处理')
        return value.get('data', {})

    def connection(self):
        verify = ssl.create_default_context(cadata=self.secret.get('manager_ca_pem') or None)
        return httpx.Client(base_url=self.base_url, verify=verify, timeout=25,
                          trust_env=False, follow_redirects=False, transport=self.transport,
                          headers={'Origin': self.base_url, 'Referer': self.base_url + '/portal/index.html',
                                   'x-sdp-clienttimezone': '480',
                                   'x-sdp-rid': base64.b64encode(urlsplit(self.base_url).netloc.encode()).decode()})

    @contextmanager
    def session(self):
        if self.secret.get('auth_mode') == 'captcha':
            raise SafeError('请先在 CertOps 输入 aTrust 图形验证码授权')
        with self.connection() as client:
            self.client = client
            logged_in = False
            try:
                imported_session = self.secret.get('auth_mode') == 'session'
                if imported_session:
                    for name, value in session_cookies(self.secret.get('session_cookie')).items():
                        client.cookies.set(name, value, domain=urlsplit(self.base_url).hostname, path='/')
                config = self.request('GET', '/api/v1/admin/getConfig')
                self.version = str(config.get('appversion', ''))
                if self.version.split('\n', 1)[0] != SUPPORTED_VERSION:
                    raise SafeError('当前仅核验 aTrust 2.5.16 的 WEB 证书接口；版本变化后请重新核验')
                if imported_session:
                    token = config.get('security', {}).get('csrfToken')
                    if not token:
                        raise SafeError('aTrust 会话无法获取 CSRF 校验，请重新授权会话')
                    client.headers['x-csrf-token'] = token
                    yield self
                    return
                auth = self.request('GET', '/passport/v1/public/authConfig', params={'needTicket': 1})
                result = self.password_login(auth)
                logged_in = True
                self.finish_login(result)
                config = self.request('GET', '/api/v1/admin/getConfig')
                client.headers['x-csrf-token'] = config.get('security', {}).get('csrfToken') or client.headers['x-csrf-token']
                yield self
            finally:
                if logged_in:
                    try:
                        self.request('POST', '/passport/v1/user/logout', data={})
                    except SafeError:
                        pass
                self.client = None

    def password_login(self, auth, answer=None):
        token = auth.get('security', {}).get('csrfToken')
        if not token or not auth.get('antiReplayRand') or 'auth/psw' not in auth.get('firstAuth', []):
            raise SafeError('aTrust 未提供支持的密码登录流程，请检查账号认证方式')
        self.client.headers['x-csrf-token'] = token
        try:
            key = rsa.RSAPublicNumbers(int(auth['pubKeyExp']), int(auth['pubKey'], 16)).public_key()
            encrypted = key.encrypt((self.secret['password'] + '_' + auth['antiReplayRand']).encode(),
                                    padding.PKCS1v15()).hex()
        except (KeyError, ValueError, TypeError):
            raise SafeError('aTrust 登录加密参数不受支持') from None
        username = self.secret['username']
        if '@' not in username:
            username += '@' + auth.get('defaultDomain', 'local')
        payload = {'username': username, 'password': encrypted, 'rememberPwd': '0'}
        if answer is not None:
            payload['graphCheckCode'] = answer
        return self.request('POST', '/passport/v1/auth/psw', data=payload)

    def finish_login(self, result):
        # The device may require its own policy checks after the password step.
        # Only the two fixed checks may run, at most once and in protocol order.
        checked = set()
        while True:
            if not isinstance(result, dict):
                raise SafeError('aTrust 登录结果格式异常，已停止')
            if (result.get('env') or {}).get('need'):
                raise SafeError('设备要求终端环境验证，请在 aTrust 管理端完成')
            step = result.get('nextService')
            if not step:
                return
            if not isinstance(step, str) or step in checked or 'auth/accessCheck' in checked:
                raise SafeError('设备登录校验步骤重复或顺序异常，已停止')
            checked.add(step)
            if step == 'auth/authCheck':
                result = self.request('GET', '/passport/v1/auth/authCheck')
            elif step == 'auth/accessCheck':
                result = self.request('POST', '/passport/v1/auth/accessCheck',
                                      data={'rnd': int(time.time() * 1000)})
            else:
                labels = {'auth/token': '动态口令', 'auth/totp': '动态口令', 'auth/sms': '短信',
                          'auth/testDevice': '设备检查', 'auth/modifyPwd': '修改密码',
                          'auth/graphcode': '额外图形验证', 'auth/alert': '访问策略确认'}
                label = labels.get(step, '其他认证')
                raise SafeError(f'aTrust 要求{label}，请在管理端核对认证策略，本次授权已停止')

    def certificates(self):
        result = []
        for page in range(1, 21):
            payload = self.request('GET', '/api/v1/cert/queryAll', params={'pageIndex': page, 'pageSize': 100})
            rows = payload.get('data') if isinstance(payload, dict) else None
            if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
                raise SafeError('aTrust 证书列表结构变化，请重新核验接口')
            result.extend(rows)
            count = int(payload.get('count', len(result)))
            if len(result) >= count:
                return [{'id': identifier(r['id']), 'name': str(r.get('name', ''))[:128],
                         'description': str(r.get('description', ''))[:512],
                         'content': str(r.get('content', ''))[:12000],
                         'validity_date': str(r.get('validityDate', ''))[:100]}
                        for r in result if r.get('id') not in BUILTIN]
            if not rows or (page > 1 and result[-len(rows):] == result[:len(rows)]):
                break
        raise SafeError('aTrust 证书列表分页未完整读取，已停止')

    def snapshot(self, config):
        identity = identifier(config.get('remote_cert_id'))
        rows = [r for r in self.certificates() if r['id'] == identity]
        if len(rows) != 1 or rows[0]['name'] != config.get('remote_cert_name'):
            raise SafeError('aTrust 证书对象 ID 或名称已变化，请重新选择证书对象')
        row = rows[0]
        detail = self.request('GET', '/api/v1/cert/view', params={'id': identity})
        details = detail.get('data') if isinstance(detail, dict) else None
        if not isinstance(details, list) or not details or not isinstance(details[0], str):
            raise SafeError('aTrust 证书详情结构变化，请重新核验接口')
        text = details[0]
        pem = re.search(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', text, re.S)
        metadata = {}
        if pem:
            try:
                metadata = cert_metadata(x509.load_pem_x509_certificate(pem[0].encode()))
            except ValueError:
                raise SafeError('aTrust 返回的公钥证书无法解析') from None
        else:
            raise SafeError('aTrust 未返回公钥证书，无法核对指纹，已停止换证')
        usage = self.request('POST', '/api/v1/cert/queryCertUsage', data={'idList': [identity]})
        usage_rows = usage.get('data') if isinstance(usage, dict) else None
        if not isinstance(usage_rows, list):
            raise SafeError('aTrust 应用引用结构变化，请重新核验接口')
        applications, bindings_digest = self.applications(identity, usage_rows)
        current = {k: (v.isoformat() if hasattr(v, 'isoformat') else v) for k, v in metadata.items()}
        return {'id': identity, 'name': row['name'], 'description': row['description'],
                'current': current, 'applications': applications,
                'version': self.version.splitlines()[0],
                'state_digest': digest({'row': row, 'detail': text, 'bindings': bindings_digest})}

    def applications(self, identity, usage_rows):
        # queryCertUsage returns names and accessModel, without application IDs.
        # Reconcile it against the complete resource list, including aliases in
        # webConf; never invent IDs or accept a truncated permission-filtered list.
        expected = []
        for item in usage_rows:
            if (not isinstance(item, dict) or item.get('id') != identity
                    or not isinstance(item.get('resourceList'), list)
                    or item.get('count') != len(item['resourceList'])):
                raise SafeError('aTrust 应用引用范围无法确认，已停止')
            for app in item['resourceList']:
                if (not isinstance(app, dict) or not isinstance(app.get('name'), str) or not app['name']
                        or not isinstance(app.get('accessModel'), str) or not app['accessModel']):
                    raise SafeError('aTrust 应用引用缺少名称或接入类型，已停止')
                expected.append((app['name'], app['accessModel']))
        applications, revisions, seen = [], [], set()
        total = None
        for page in range(1, 51):
            payload = self.request('GET', '/api/v1/resource/queryAllResource',
                                   params={'pageIndex': page, 'pageSize': 100})
            rows = payload.get('data') if isinstance(payload, dict) else None
            count = payload.get('count') if isinstance(payload, dict) else None
            if (not isinstance(rows, list) or not isinstance(count, int) or count < 0
                    or total is not None and count != total):
                raise SafeError('aTrust 应用清单结构或数量变化，请重新预览')
            total = count
            for resource in rows:
                if (not isinstance(resource, dict) or not isinstance(resource.get('id'), str)
                        or not resource['id'] or resource['id'] in seen):
                    raise SafeError('aTrust 应用清单分页不完整或重复，已停止')
                seen.add(resource['id'])
                web_conf = resource.get('webConf') or {}
                if isinstance(web_conf, str):
                    try:
                        web_conf = json.loads(web_conf)
                    except ValueError:
                        raise SafeError('aTrust 应用证书引用配置无法解析，已停止') from None
                refs = []
                def references(value, path):
                    if isinstance(value, dict):
                        for key, field in value.items():
                            child = path + '.' + key
                            if key in ('trustedCertId', 'backupCertId', 'sm2signCertId', 'sm2encCertId') and field == identity:
                                refs.append(child)
                            elif isinstance(field, (list, dict)):
                                references(field, child)
                    elif isinstance(value, list):
                        for index, field in enumerate(value):
                            references(field, f'{path}[{index}]')
                references({k: resource[k] for k in ('trustedCertId', 'backupCertId', 'sm2signCertId', 'sm2encCertId', 'addressList') if k in resource}, 'resource')
                references(web_conf, 'webConf')
                if refs:
                    if (not isinstance(resource.get('name'), str) or not resource['name']
                            or not isinstance(resource.get('accessModel'), str) or not resource['accessModel']):
                        raise SafeError('aTrust 关联应用缺少名称或接入类型，已停止')
                    applications.append({'id': resource['id'], 'name': resource['name'],
                                         'access_model': resource['accessModel'], 'certificate_references': sorted(refs)})
                    revisions.append({'id': resource['id'], 'updated_at': resource.get('updatedAt')})
            if len(seen) == total:
                break
            if not rows or len(seen) > total:
                raise SafeError('aTrust 应用清单分页未完整读取，已停止')
        else:
            raise SafeError('aTrust 应用清单超过支持的完整读取范围，已停止')
        if Counter(expected) != Counter((app['name'], app['access_model']) for app in applications):
            raise SafeError('aTrust 证书引用与应用清单不一致，请核对应用读取权限或刷新后重试')
        applications.sort(key=lambda app: app['id'])
        revisions.sort(key=lambda app: app['id'])
        return applications, digest({'applications': applications, 'revisions': revisions})

    def update(self, snapshot, version, key_pem):
        chain = x509.load_pem_x509_certificates(version.cert_pem.encode())
        key = serialization.load_pem_private_key(key_pem.encode(), password=None)
        password = secrets.token_urlsafe(24)
        encryption = (serialization.PrivateFormat.PKCS12.encryption_builder().kdf_rounds(20000)
                      .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
                      .hmac_hash(hashes.SHA1()).build(password.encode()))
        pfx = pkcs12.serialize_key_and_certificates(snapshot['name'].encode(), key, chain[0], chain[1:], encryption)
        # Same multipart submission as the WEB dialog, including its key-size
        # check. A warning/error is never acknowledged by an automatic retry.
        self.request('POST', '/api/v1/cert/update', data={'id': snapshot['id'],
                     'name': snapshot['name'], 'description': snapshot['description'],
                     'password': password, 'filename': 'certops.p12', 'certLengthCheck': 'true'},
                     files={'file': ('certops.p12', pfx, 'application/x-pkcs12')})


def read_snapshot(secret, config):
    with ATrust(secret).session() as api:
        return api.snapshot(config)


def approval(target, version, credential, snapshot, *, expires):
    return seal({'target_id': target.id, 'version_id': version.id,
                 'credential_digest': digest(credential.encrypted), 'config_digest': digest(target.config),
                 'snapshot': snapshot, 'expires': expires})


def approved(job, target, version, credential, *, allow_expired=False):
    try:
        value = unseal(job.args.get('atrust_approval', ''))
        valid = (not job.args.get('automatic') and value['target_id'] == target.id
                 and value['version_id'] == version.id and value['credential_digest'] == digest(credential.encrypted)
                 and value['config_digest'] == digest(target.config)
                 and (allow_expired or value['expires'] > now().timestamp()))
        if valid:
            return value['snapshot']
    except Exception:
        pass
    raise SafeError('aTrust 仅允许人工预览确认后部署；确认已过期或配置发生变化，请重新预览')


def require_scope(snapshot, version):
    names = snapshot['current'].get('domains', [])
    if not names:
        raise SafeError('aTrust 当前证书域名范围无法确认，已停止换证')
    if any(not covers(version.domains, name) for name in names):
        raise SafeError('新证书未覆盖 aTrust 当前证书的全部域名，替换可能影响其他应用')
