# Read-only business TLS checks are independent of the management plane.
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from cryptography import x509

from .certificates import cert_metadata, domain_name
from .db import now
from .security import SafeError


def domains(config, default):
    names = config.get('tls_domains') or [default]
    if not isinstance(names, list) or len(names) > 64 or not all(isinstance(n, str) for n in names):
        raise SafeError('请填写 1 至 64 个业务域名')
    names = list(dict.fromkeys(domain_name(n) for n in names))
    if any('*' in n or '.' not in n or ':' in n or n.replace('.', '').isdigit() for n in names):
        raise SafeError('TLS 巡检请填写具体业务域名，不支持 IP 和通配符')
    return names


def endpoint(name, context, expected):
    row = {'domain': name, 'ok': False}
    try:
        with socket.create_connection((name, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=name) as conn:
                data = cert_metadata(x509.load_der_x509_certificate(conn.getpeercert(binary_form=True)))
        row.update(fingerprint=data['fingerprint'], not_after=data['not_after'].isoformat(),
                   days_left=(data['not_after'] - now()).days, trusted=True)
        if expected and data['fingerprint'] != expected:
            row['error'] = '与绑定证书指纹不一致'
        else:
            row['ok'] = True
    except socket.gaierror:
        row['error'] = 'DNS 无法解析'
    except ssl.SSLCertVerificationError:
        row['error'] = '证书链、域名或有效期校验失败'
    except TimeoutError:
        row['error'] = '连接超时'
    except (OSError, ValueError, SafeError):
        row['error'] = 'TLS 连接或证书解析失败'
    return row


def inspect(target, expected):
    names = domains(target.config, target.domain)
    context = ssl.create_default_context()
    with ThreadPoolExecutor(max_workers=5) as pool:
        rows = list(pool.map(lambda name: endpoint(name, context, expected), names))
    verified = [r for r in rows if r['ok']]
    dates = [r['not_after'] for r in rows if r.get('not_after')]
    fingerprints = {r['fingerprint'] for r in rows if r.get('fingerprint')}
    failures = [r for r in rows if not r['ok']]
    result = {'verification_source': 'atrust_tls', 'observed_at': now().isoformat(),
              'endpoints': rows, 'verified_count': len(verified), 'total': len(rows),
              'fingerprint': next(iter(fingerprints)) if len(fingerprints) == 1 and not failures else None,
              'ok': not failures and len(fingerprints) == 1,
              'expected_fingerprint': expected, 'version_matches': bool(expected and fingerprints == {expected}),
              'probe_failed': not dates}
    if dates:
        result.update(not_after=min(dates), days_left=(datetime.fromisoformat(min(dates)) - now()).days)
    if failures:
        result['error'] = '、'.join(r['domain'] + ' ' + r['error'] for r in failures[:4])
    elif len(fingerprints) > 1:
        result['error'] = '业务入口返回了不同的证书'
    return result
