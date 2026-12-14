import copy
import base64
import json
import unittest
from datetime import timedelta
from email import policy
from email.parser import BytesParser
from types import SimpleNamespace
from unittest.mock import patch

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from tests import test_system as base
from app import atrust
from app.certificates import add_version, cert_metadata
from app.db import Certificate, Credential, Job, Session, Target, now
from app.security import SafeError, clean_error, seal, unseal
from app.worker import auto_deploy, run_deploy, run_probe, schedule


def tearDownModule():
    base.engine.dispose()


SECRET = {'base_url': 'https://access.example.test:4433', 'username': 'automation',
          'password': 'fixture-password-do-not-log'}
CONFIG = {'remote_cert_id': 'web-cert-1', 'remote_cert_name': 'UAT certificate'}


def snapshot(pem):
    current = cert_metadata(x509.load_pem_x509_certificate(pem.encode()))
    return {'id': CONFIG['remote_cert_id'], 'name': CONFIG['remote_cert_name'], 'description': '',
            'current': {k: v.isoformat() if hasattr(v, 'isoformat') else v for k, v in current.items()},
            'applications': [{'id': 'app-1', 'name': 'UAT portal'}],
            'version': atrust.SUPPORTED_VERSION, 'state_digest': atrust.digest(pem)}


class HttpAdapterTests(unittest.TestCase):
    def test_realistic_login_encryption_session_csrf_and_public_certificate_readback(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem, _ = base.bundle()
        paths = []
        def handler(request):
            path = request.url.path
            paths.append(path)
            if path == '/api/v1/admin/getConfig':
                data = {'appversion': atrust.SUPPORTED_VERSION + '\nSDPC build', 'security': {'csrfToken': 'fixture-csrf'}}
            elif path == '/passport/v1/public/authConfig':
                self.assertEqual(request.url.params['needTicket'], '1')
                self.assertEqual(request.headers['x-sdp-rid'], base64.b64encode(b'access.example.test:4433').decode())
                data = {'firstAuth': ['auth/psw'], 'security': {'csrfToken': 'fixture-csrf'},
                        'antiReplayRand': 'fixture-nonce', 'pubKeyExp': '65537',
                        'pubKey': format(key.public_key().public_numbers().n, 'x')}
                return httpx.Response(200, json={'code': 0, 'data': data},
                                      headers={'set-cookie': 'sid=fixture-session; Path=/; Secure'})
            else:
                self.assertIn('sid=fixture-session', request.headers.get('cookie', ''))
                self.assertEqual(request.headers['x-csrf-token'], 'fixture-csrf')
                if path == '/passport/v1/auth/psw':
                    payload = json.loads(request.content)
                    self.assertNotIn('graphCheckCode', payload)
                    self.assertEqual(payload['username'], 'automation@local')
                    plaintext = key.decrypt(bytes.fromhex(payload['password']), padding.PKCS1v15())
                    self.assertEqual(plaintext.decode(), SECRET['password'] + '_fixture-nonce')
                    self.assertNotIn(SECRET['password'].encode(), request.content)
                    data = {'nextService': ''}
                elif path == '/api/v1/cert/queryAll':
                    data = {'count': 1, 'data': [{'id': 'web-cert-1', 'name': 'UAT certificate'}]}
                elif path == '/api/v1/cert/view':
                    data = {'data': ['Certificate:\n' + pem]}
                elif path == '/api/v1/cert/queryCertUsage':
                    self.assertEqual(json.loads(request.content), {'idList': ['web-cert-1']})
                    data = {'data': [{'id': 'web-cert-1', 'name': 'UAT certificate', 'count': 1,
                                     'resourceList': [{'accessModel': 'WEB', 'name': 'UAT portal'}]}]}
                elif path == '/api/v1/resource/queryAllResource':
                    data = {'count': 1, 'data': [{'id': 'app-1', 'name': 'UAT portal', 'accessModel': 'WEB',
                                                  'trustedCertId': 'web-cert-1', 'webConf': '{}'}]}
                elif path == '/passport/v1/user/logout':
                    data = {}
                else:
                    self.fail('Unexpected endpoint')
            return httpx.Response(200, json={'code': 0, 'data': data})
        with atrust.ATrust(SECRET, transport=httpx.MockTransport(handler)).session() as api:
            current = api.snapshot(CONFIG)
        self.assertEqual(current['current']['fingerprint'], snapshot(pem)['current']['fingerprint'])
        self.assertEqual([{k: app[k] for k in ('id', 'name')} for app in current['applications']], snapshot(pem)['applications'])
        self.assertNotIn('/api/v1/cert/update', paths)
        self.assertEqual(paths[-1], '/passport/v1/user/logout')

    def test_unsupported_version_never_transmits_credentials(self):
        paths = []
        def handler(request):
            paths.append(request.url.path)
            return httpx.Response(200, json={'code': 0, 'data': {'appversion': 'aTrust9.0'}})
        with self.assertRaisesRegex(SafeError, '版本变化'):
            with atrust.ATrust(SECRET, transport=httpx.MockTransport(handler)).session():
                self.fail('Unsupported session accepted')
        self.assertEqual(paths, ['/api/v1/admin/getConfig'])

    def test_https_origin_and_builtin_guards(self):
        for url in ['http://access.example.test', 'https://u:p@access.example.test',
                    'https://access.example.test/api', 'https://access.example.test?token=x']:
            with self.assertRaises(SafeError):
                atrust.origin(url)
        for value in ['default', 'sm2sign', 'sm2enc', '../cert', '']:
            with self.assertRaises(SafeError):
                atrust.identifier(value)

    def test_device_authorization_checks_are_ordered_fixed_and_non_repeating(self):
        from unittest.mock import call, ANY
        api = atrust.ATrust(SECRET)
        with patch.object(api, 'request', side_effect=[{'nextService': 'auth/accessCheck'}, {}]) as send:
            api.finish_login({'nextService': 'auth/authCheck'})
            self.assertEqual(send.call_args_list, [call('GET', '/passport/v1/auth/authCheck'),
                call('POST', '/passport/v1/auth/accessCheck', data={'rnd': ANY})])
        with patch.object(api, 'request', return_value={'nextService': 'auth/authCheck'}) as send:
            with self.assertRaises(SafeError):
                api.finish_login({'nextService': 'auth/authCheck'})
            self.assertEqual(send.call_count, 1)
        for step in ['auth/sms', 'auth/token', 'auth/unknown', 'https://other.example.test']:
            with patch.object(api, 'request') as send, self.assertRaises(SafeError):
                api.finish_login({'nextService': step})
            send.assert_not_called()

    def test_update_packages_matching_private_key_and_public_certificate_in_encrypted_p12(self):
        pem, key = base.bundle()
        requests = []
        def handler(request):
            requests.append(request)
            self.assertEqual(request.url.path, '/api/v1/cert/update')
            message = BytesParser(policy=policy.default).parsebytes(
                b'Content-Type: ' + request.headers['content-type'].encode() + b'\r\n\r\n' + request.content)
            fields = {part.get_param('name', header='content-disposition'): part.get_payload(decode=True)
                      for part in message.iter_parts()}
            self.assertEqual(fields['id'], b'web-cert-1')
            self.assertEqual(fields['name'], b'UAT certificate')
            self.assertEqual(fields['certLengthCheck'], b'true')
            restored_key, restored_cert, _ = pkcs12.load_key_and_certificates(fields['file'], fields['password'])
            self.assertEqual(cert_metadata(restored_cert)['fingerprint'], snapshot(pem)['current']['fingerprint'])
            self.assertEqual(restored_key.public_key().public_numbers(), restored_cert.public_key().public_numbers())
            self.assertNotIn(key.encode(), request.content)
            return httpx.Response(200, json={'code': 0, 'data': {}})
        api = atrust.ATrust(SECRET)
        with httpx.Client(base_url=SECRET['base_url'], transport=httpx.MockTransport(handler)) as client:
            api.client = client
            api.update(snapshot(pem), SimpleNamespace(cert_pem=pem), key)
        self.assertEqual(len(requests), 1)

    def test_error_does_not_reflect_sensitive_response_body(self):
        api = atrust.ATrust(SECRET)
        with httpx.Client(base_url=SECRET['base_url'], transport=httpx.MockTransport(lambda request:
                httpx.Response(200, json={'code': 99, 'msg': SECRET['password'], 'data': {'private_key': 'secret'}}))) as client:
            api.client = client
            with self.assertRaises(SafeError) as raised:
                api.request('GET', '/api/v1/cert/queryAll')
        self.assertNotIn(SECRET['password'], str(raised.exception))
        self.assertNotIn('private_key', str(raised.exception))

    def test_authorized_session_uses_only_fixed_origin_and_is_never_logged_out(self):
        calls = []
        secret = {'base_url': SECRET['base_url'], 'auth_mode': 'session', 'session_cookie': 'Cookie: sid=fixture-session; other=fixture-value'}
        def handler(request):
            calls.append(request.url.path)
            self.assertIn('sid=fixture-session', request.headers['cookie'])
            if request.url.path == '/api/v1/admin/getConfig':
                data = {'appversion': atrust.SUPPORTED_VERSION, 'security': {'csrfToken': 'fixture-csrf'}}
            else:
                self.assertEqual(request.url.path, '/api/v1/cert/queryAll')
                self.assertEqual(request.headers['x-csrf-token'], 'fixture-csrf')
                data = {'count': 0, 'data': []}
            return httpx.Response(200, json={'code': 0, 'data': data})
        with atrust.ATrust(secret, transport=httpx.MockTransport(handler)).session() as api:
            self.assertEqual(api.certificates(), [])
            with self.assertRaises(SafeError):
                api.request('GET', 'https://other.example.test/api/v1/cert/queryAll')
        self.assertEqual(calls, ['/api/v1/admin/getConfig', '/api/v1/cert/queryAll'])

    def test_cookie_validation_and_log_redaction(self):
        for cookie in ['', 'sid=x\r\nHost: other.example.test', 'invalid cookie', None]:
            with self.assertRaises(SafeError):
                atrust.session_cookies(cookie)
        for text in ['Cookie: sid=fixture-secret; extra=other-secret',
                     "{'session_cookie':'fixture-secret; extra=other-secret'}",
                     'x-csrf-token: fixture-secret']:
            redacted = clean_error(text)
            self.assertNotIn('fixture-secret', redacted)
            self.assertNotIn('other-secret', redacted)

    def test_application_pagination_resolves_aliases_and_tracks_configuration_revision(self):
        main = {'id': 'app-main', 'name': 'Main', 'accessModel': 'WEB', 'trustedCertId': 'web-cert-1', 'updatedAt': 'before'}
        alias = {'id': 'app-alias', 'name': 'Alias', 'accessModel': 'WEB',
                 'webConf': json.dumps({'aliasWithCertList': [{'trustedCertId': 'web-cert-1'}]})}
        unrelated = [{'id': 'other-' + str(i), 'name': 'Other', 'accessModel': 'L3VPN'} for i in range(99)]
        pages = []
        def handler(request):
            page = int(request.url.params['pageIndex']); pages.append(page)
            return httpx.Response(200, json={'code': 0, 'data': {'count': 101,
                'data': [main, *unrelated] if page == 1 else [alias]}})
        usage = [{'id': 'web-cert-1', 'count': 2, 'resourceList': [
            {'name': 'Main', 'accessModel': 'WEB'}, {'name': 'Alias', 'accessModel': 'WEB'}]}]
        api = atrust.ATrust(SECRET)
        with httpx.Client(base_url=SECRET['base_url'], transport=httpx.MockTransport(handler)) as client:
            api.client = client
            apps, before = api.applications('web-cert-1', usage)
            self.assertEqual(pages, [1, 2])
            self.assertEqual([a['id'] for a in apps], ['app-alias', 'app-main'])
            self.assertIn('webConf.aliasWithCertList[0].trustedCertId', apps[0]['certificate_references'])
            main['updatedAt'] = 'after'
            _, after = api.applications('web-cert-1', usage)
            self.assertNotEqual(before, after)

    def test_permission_filtered_or_duplicate_resource_pages_cannot_approve_scope(self):
        resource = {'id': 'app-1', 'name': 'Visible', 'accessModel': 'WEB', 'trustedCertId': 'web-cert-1'}
        api = atrust.ATrust(SECRET)
        usage = [{'id': 'web-cert-1', 'count': 2, 'resourceList': [
            {'name': 'Visible', 'accessModel': 'WEB'}, {'name': 'Hidden', 'accessModel': 'WEB'}]}]
        for count, error in [(1, '不一致'), (2, '重复')]:
            with httpx.Client(base_url=SECRET['base_url'], transport=httpx.MockTransport(lambda request:
                    httpx.Response(200, json={'code': 0, 'data': {'count': count, 'data': [resource]}}))) as client:
                api.client = client
                with self.assertRaisesRegex(SafeError, error):
                    api.applications('web-cert-1', usage)


class ManualDeploymentTests(base.BaseTest):
    login = base.ApiTests.login

    def setUp(self):
        super().setUp()
        self.client = TestClient(base.app, base_url='http://127.0.0.1:18090')
        self.client.__enter__()
        self.client.headers['origin'] = 'http://127.0.0.1:18090'
        self.login()
        self.old_pem, _ = base.bundle(['*.example.test', 'example.test'])
        with Session() as db:
            credential = Credential(name='aTrust', kind='atrust', encrypted=seal(SECRET), summary={'base_url': SECRET['base_url']})
            certificate = Certificate(name='replacement', auto_deploy=True)
            db.add_all([credential, certificate]); db.flush()
            version = add_version(db, certificate, *base.bundle(['*.example.test', 'example.test']))
            target = Target(name='aTrust WEB UAT', kind='atrust', domain='api.example.test', region='global',
                            resource_key='atrust:web-cert-1', config=CONFIG, credential_id=credential.id,
                            certificate_id=certificate.id, enabled=True, auto_deploy=False)
            db.add(target); db.commit()
            self.target_id, self.cert_id, self.version_id, self.credential_id = target.id, certificate.id, version.id, credential.id
        self.current = snapshot(self.old_pem)
        self.reader = patch('app.atrust.read_snapshot', return_value=self.current)
        self.reader.start()

    def tearDown(self):
        self.reader.stop()
        self.client.__exit__(None, None, None)

    def test_missing_confirmation_and_automatic_flags_never_enqueue(self):
        for path in [f'/api/targets/{self.target_id}/deploy', f'/api/certificates/{self.cert_id}/deploy']:
            self.assertEqual(self.client.post(path, json={}).status_code, 400)
        with Session() as db:
            target = db.get(Target, self.target_id)
            target.auto_deploy = True  # Legacy/direct DB flags must not bypass the server policy.
            auto_deploy(db, db.get(Certificate, self.cert_id), db.get(base.Version, self.version_id))
            schedule(db)
            self.assertEqual(db.scalar(select(func.count()).select_from(Job).where(Job.kind == 'deploy')), 0)
            job = Job(kind='deploy', certificate_id=self.cert_id, target_id=self.target_id,
                      version_id=self.version_id, args={'automatic': True}, progress={})
            db.add(job); db.commit()
            with patch('app.worker.atrust.ATrust') as remote:
                with self.assertRaisesRegex(SafeError, '人工'):
                    run_deploy(db, job)
                remote.assert_not_called()

    def test_session_credential_is_encrypted_and_replaces_unused_password(self):
        cookie = 'sid=fixture-sensitive-session'
        result = self.client.patch(f'/api/credentials/{self.credential_id}', json={
            'name': 'aTrust', 'kind': 'atrust', 'secrets': {'auth_mode': 'session', 'session_cookie': cookie}})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertNotIn(cookie, result.text)
        self.assertNotIn('fixture-sensitive-session', self.client.get('/api/credentials').text)
        with Session() as db:
            row = db.get(Credential, self.credential_id)
            self.assertNotIn(cookie, row.encrypted)
            secret = unseal(row.encrypted)
            self.assertEqual(secret['session_cookie'], cookie)
            self.assertNotIn('password', secret)
            self.assertNotIn('username', secret)

    def test_preview_lists_all_applications_and_remote_drift_rejects_confirmation(self):
        preview = self.client.get(f'/api/targets/{self.target_id}/deploy-preview').json()
        self.assertTrue(preview['can_submit'])
        self.assertEqual(preview['targets'][0]['atrust']['applications'], self.current['applications'])
        self.assertNotIn('_atrust_approvals', preview)
        self.current['state_digest'] = 'remote-resource-changed'
        result = self.client.post(f'/api/targets/{self.target_id}/deploy', json={'preview_token': preview['preview_token']})
        self.assertEqual(result.status_code, 400)
        with Session() as db:
            self.assertEqual(db.scalar(select(func.count()).select_from(Job)), 0)

    def test_new_certificate_must_cover_existing_shared_certificate_scope(self):
        self.current['current']['domains'].append('outside.example.net')
        preview = self.client.get(f'/api/targets/{self.target_id}/deploy-preview').json()
        self.assertFalse(preview['can_submit'])
        self.assertIn('全部域名', preview['blockers'][0])

    def test_failed_read_does_not_present_stale_fingerprint_as_fresh_proof(self):
        with Session() as db:
            target = db.get(Target, self.target_id)
            target.observed = {**self.current['current'], 'ok': True, 'verification_source': 'atrust_api'}
            with patch('app.atrust_tls.inspect', side_effect=SafeError('network unavailable')):
                observed = run_probe(db, target)
            self.assertTrue(observed['probe_failed'])
            self.assertFalse(observed['version_matches'])
            self.assertIsNone(observed['fingerprint'])

    def test_business_probe_without_login_reports_partial_dns_and_mismatch(self):
        with Session() as db:
            target = db.get(Target, self.target_id)
            target.config = {**target.config, 'tls_domains': ['api.example.test', 'dns.example.test', 'old.example.test']}
            current = db.get(base.Version, self.version_id).fingerprint
            def check(name, context, expected):
                self.assertEqual(expected, current)
                if name.startswith('dns.'):
                    return {'domain': name, 'ok': False, 'error': 'DNS 无法解析'}
                ok = name.startswith('api.')
                return {'domain': name, 'ok': ok, 'error': '' if ok else '指纹不一致',
                        'fingerprint': current if ok else 'b'*64,
                        'not_after': (now() + timedelta(days=32 if ok else 2)).isoformat()}
            with patch('app.atrust_tls.endpoint', side_effect=check), patch('app.worker.credential_secret') as login:
                result = run_probe(db, target)
                login.assert_not_called()
            self.assertEqual((result['verified_count'], result['total']), (1, 3))
            self.assertIsNone(result['fingerprint'])
            self.assertFalse(result['ok'])
            self.assertFalse(result['version_matches'])
            self.assertIn('DNS', result['error'])
            self.assertLessEqual(result['days_left'], 2)

    def interactive(self):
        result = self.client.patch('/api/credentials/' + self.credential_id, json={
            'name': 'interactive', 'kind': 'atrust', 'secrets': {'auth_mode': 'captcha'}})
        self.assertEqual(result.status_code, 200)
        return '/api/atrust/' + self.credential_id

    def fake_device(self, next_service=''):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.login_calls = 0
        def handler(request):
            path = request.url.path
            headers = {}
            if path.endswith('admin/getConfig'):
                data = {'appversion': atrust.SUPPORTED_VERSION, 'security': {'csrfToken': 'fixture-csrf'}}
            elif path.endswith('public/authConfig'):
                data = {'antiReplayRand': 'rand', 'firstAuth': ['auth/psw'], 'security': {'csrfToken': 'challenge-csrf'},
                        'pubKeyExp': '65537', 'pubKey': format(key.public_key().public_numbers().n, 'x')}
                headers = {'Set-Cookie': 'ticket=fixture-start; Path=/; Secure; HttpOnly'}
            elif path.endswith('public/checkCode'):
                self.assertIn('ticket=fixture-start', request.headers['cookie'])
                return httpx.Response(200, content=b'\xff\xd8\xffsample', headers={'Content-Type': 'image/jpeg',
                                      'Set-Cookie': 'code=fixture-captcha; Path=/; Secure'})
            elif path.endswith('auth/psw'):
                self.login_calls += 1
                self.assertIn('code=fixture-captcha', request.headers['cookie'])
                self.assertEqual(request.headers['x-csrf-token'], 'challenge-csrf')
                body = json.loads(request.content)
                self.assertEqual(json.loads(body['graphCheckCode']), {
                    'coordinates': [[30, 49], [149, 99], [234, 130]], 'width': 272, 'height': 192})
                self.assertEqual(key.decrypt(bytes.fromhex(body['password']), padding.PKCS1v15()).decode(),
                                 SECRET['password'] + '_rand')
                headers = {'Set-Cookie': 'ticket=fixture-logged-in; Path=/; Secure; HttpOnly'}
                data = {'nextService': next_service}
            elif path.endswith('cert/queryAll'):
                self.assertIn('ticket=fixture-logged-in', request.headers['cookie'])
                data = {'count': 0, 'data': []}
            else:
                self.fail(path)
            return httpx.Response(200, json={'code': 0, 'data': data}, headers=headers)
        return patch.object(atrust.ATrust, 'connection', side_effect=lambda: httpx.Client(
            base_url=SECRET['base_url'], transport=httpx.MockTransport(handler)))

    def test_captcha_scoped_one_use_without_implicit_deployment(self):
        from app.db import ATrustTicket
        base_path = self.interactive()
        uri = f'/api/targets/{self.target_id}/deploy-preview'
        self.assertFalse(self.client.get(uri).json()['can_submit'])
        with self.fake_device():
            picture = self.client.post(base_path + '/challenge').json()
            self.assertTrue(picture['image'].startswith('data:image/jpeg;base64,'))
            self.assertNotIn('fixture-', str(picture))
            answer = {'challenge_id': picture['challenge_id'], 'answer': [[30, 49], [149, 99], [234, 130]]}
            response = self.client.post(base_path + '/authorize', json=answer)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(self.client.post(base_path + '/authorize', json=answer).status_code, 400)
            self.assertEqual(self.login_calls, 1)
            self.assertEqual(self.client.get(base_path + '/certificates').status_code, 200)
            preview = self.client.get(uri)
            self.assertTrue(preview.json()['can_submit'], preview.text)
            self.assertNotIn('fixture-logged-in', response.text + preview.text)
            self.assertNotIn('_grant_id', preview.text)
            with Session() as db:
                self.assertEqual(db.scalar(select(func.count()).select_from(Job)), 0)
                grant = db.scalar(select(ATrustTicket).where(ATrustTicket.stage == 'grant'))
                self.assertNotIn('fixture-logged-in', grant.encrypted)
                job = self.confirmed_job(db)
                self.assertNotIn('fixture-logged-in', json.dumps(job.args))
                grant.expires_at = now() - timedelta(seconds=1)
                db.commit()
                with self.assertRaisesRegex(SafeError, '验证码'):
                    run_deploy(db, job)

    def test_captcha_rejects_other_login_or_credential_revision(self):
        base_path = self.interactive()
        with self.fake_device():
            picture = self.client.post(base_path + '/challenge').json()
            other = self.client.post('/api/login', json={'username': 'admin', 'password': 'changed-strong-password-12345'})
            self.assertEqual(other.status_code, 200, other.text)
            self.client.headers['x-csrf-token'] = other.json()['csrf']
            answer = {'challenge_id': picture['challenge_id'], 'answer': [[30, 49], [149, 99], [234, 130]]}
            self.assertEqual(self.client.post(base_path + '/authorize', json=answer).status_code, 400)
            answer['challenge_id'] = self.client.post(base_path + '/challenge').json()['challenge_id']
            self.interactive()
            self.assertEqual(self.client.post(base_path + '/authorize', json=answer).status_code, 400)
            self.assertEqual(self.login_calls, 0)

    def test_point_selection_rejects_missing_and_out_of_bounds_coordinates(self):
        path = self.interactive()
        with self.fake_device():
            picture = self.client.post(path + '/challenge').json()
            for bad in ([], [[1, 2], [4, 4]], [[3, 4], [10, 15], [100, 160]],
                        [[1, 6], [272, 12], [30, 50]], [[False, 5], [10, 12], [4, 9]]):
                data = {'challenge_id': picture['challenge_id'], 'answer': bad}
                self.assertEqual(self.client.post(path + '/authorize', json=data).status_code, 400)
            self.assertEqual(self.login_calls, 0)

    def test_captcha_secondary_auth_stops_without_grant_or_retry(self):
        base_path = self.interactive()
        with self.fake_device('auth/otp'):
            picture = self.client.post(base_path + '/challenge').json()
            data = {'challenge_id': picture['challenge_id'], 'answer': [[30, 49], [149, 99], [234, 130]]}
            for _ in range(2):
                self.assertEqual(self.client.post(base_path + '/authorize', json=data).status_code, 400)
            self.assertEqual(self.login_calls, 1)
            self.assertEqual(self.client.get(base_path + '/certificates').status_code, 400)

    def confirmed_job(self, db):
        preview = self.client.get(f'/api/targets/{self.target_id}/deploy-preview').json()
        result = self.client.post(f'/api/targets/{self.target_id}/deploy', json={'preview_token': preview['preview_token']})
        self.assertEqual(result.status_code, 200, result.text)
        return db.get(Job, result.json()['job_id'])

    def test_expired_approval_and_changed_remote_state_stop_before_upload(self):
        with Session() as db:
            job = self.confirmed_job(db)
            value = unseal(job.args['atrust_approval']); value['expires'] = now().timestamp() - 1
            job.args = {**job.args, 'atrust_approval': seal(value)}; db.commit()
            with patch('app.worker.atrust.ATrust') as remote:
                with self.assertRaisesRegex(SafeError, '过期'):
                    run_deploy(db, job)
                remote.assert_not_called()
            value['expires'] = (now() + timedelta(minutes=2)).timestamp()
            job.args = {**job.args, 'atrust_approval': seal(value)}; db.commit()
            with patch('app.worker.atrust.ATrust') as remote:
                api = remote.return_value.session.return_value.__enter__.return_value
                changed = copy.deepcopy(self.current); changed['state_digest'] = 'changed'
                api.snapshot.return_value = changed
                with self.assertRaisesRegex(SafeError, '远端证书或应用引用已变化'):
                    run_deploy(db, job)
                api.update.assert_not_called()

    def test_ambiguous_upload_is_reconciled_without_resubmitting(self):
        with Session() as db:
            job = self.confirmed_job(db)
            with patch('app.worker.atrust.ATrust') as remote:
                api = remote.return_value.session.return_value.__enter__.return_value
                api.snapshot.return_value = self.current
                api.update.side_effect = SafeError('connection lost after request')
                with self.assertRaises(SafeError):
                    run_deploy(db, job)
                api.update.assert_called_once()
                self.assertTrue(job.progress['submission_started'])
            version = db.get(base.Version, self.version_id)
            with patch('app.worker.atrust.ATrust') as remote:
                api = remote.return_value.session.return_value.__enter__.return_value
                api.snapshot.return_value = snapshot(version.cert_pem)
                run_deploy(db, job)
                api.update.assert_not_called()
            self.assertEqual(db.get(Target, self.target_id).deployed_version_id, self.version_id)
            self.assertEqual(job.progress['verified_fingerprint'], version.fingerprint)
