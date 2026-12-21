# Keep subscription order domains separate from issued certificate SANs.
from .certificates import domain_name
from .db import now
from .security import SafeError


def instance_domains(domains, detail):
    if not isinstance(detail, dict) or not domains:
        raise SafeError('无法核实订阅实例或申请域名')
    if str(detail.get('Status', '')).lower() in ('expired', 'disabled', 'released', 'deleted', 'revoked'):
        raise SafeError('SSL 订阅已到期或不可用，请核对实例')
    try:
        end = int(detail.get('InstanceEndTime') or 0)
        if end and (end / 1000 if end > 10**11 else end) <= now().timestamp():
            raise SafeError('SSL 订阅已到期，请核对实例')
        capacity = tuple(int(detail.get(k) or 0) for k in ('WildcardDomainCount', 'FullDomainCount'))
    except (ValueError, TypeError):
        raise SafeError('无法核实订阅有效期或规格') from None
    wanted = list(dict.fromkeys(domain_name(d) for d in domains))
    raw = detail.get('Domain') or ''
    if not isinstance(raw, str):
        raise SafeError('订阅实例域名格式异常')
    bound = list(dict.fromkeys(domain_name(d) for d in raw.split(',') if d.strip()))
    if not bound and (detail.get('CertificateId') or not any(capacity)):
        raise SafeError('无法核实实例绑定域名或可用规格，请在阿里云核对')
    # A wildcard order can include its base name on the issued leaf. Never
    # infer arbitrary subdomains or drop a separately purchased single name.
    wild = {d for d in wanted if d.startswith('*.')}
    base = {d[2:] for d in wild}
    if bound:
        if set(bound) - set(wanted) or set(wanted) - set(bound) - base:
            raise SafeError(f"订阅域名不匹配：实例绑定 {','.join(bound)}，申请 {','.join(wanted)}。请更换订阅实例")
        order = bound
    else:
        order = wanted
    if any(capacity):
        if capacity[1] == len(set(order) - wild - base):
            order = [d for d in order if d not in base]
        if (len(wild), len(order) - len(wild)) != capacity:
            raise SafeError(f'订阅规格不匹配：可用通配符 {capacity[0]} 个、单域名 {capacity[1]} 个，请核对申请域名')
    return ','.join(order)


def preflight(api, instance, domains):
    if not isinstance(instance, str) or not instance.strip():
        raise SafeError('请填写阿里云 SSL V2.0 订阅实例 ID')
    detail = api.rpc('cas', 'GetInstanceDetail', InstanceId=instance)
    if not isinstance(detail, dict) or detail.get('InstanceId') != instance:
        raise SafeError('阿里云返回的订阅实例 ID 不一致，已停止申请')
    return detail, instance_domains(domains, detail)
