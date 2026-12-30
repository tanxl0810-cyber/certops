"""Encrypted single-host delivery over a pinned Yunxiao VMDeploy flow."""
import base64
import hmac
import json
import os
import re

from cryptography.fernet import Fernet, InvalidToken

from .security import SafeError, unseal


def host_key(runner):
    context = 'certops-push-v1:' + runner.target_id + ':' + runner.token_hash
    return base64.urlsafe_b64encode(hmac.digest(os.environ['ENCRYPTION_KEY'].encode(), context.encode(), 'sha256'))


def packet(key, job, execution, version):
    config = execution.snapshot
    manifest = {k: config[k] for k in ('machine_id', 'pipeline_id', 'certificate_path', 'private_key_path', 'domain')}
    manifest.update(target_id=execution.target_id, operation=job.kind, job_id=job.id,
                    attempt_id=execution.attempt_id, version_id=version.id, fingerprint=version.fingerprint)
    if job.kind == 'deploy':
        manifest['bundle'] = dict(version_id=version.id, fingerprint=version.fingerprint,
                                  cert_pem=version.cert_pem, key_pem=unseal(version.key_encrypted))
    elif job.kind != 'probe':
        raise SafeError('不支持该下发任务')
    return Fernet(key).encrypt(json.dumps(manifest).encode()).decode()


def read_report(log, key, job, attempt):
    tokens = re.findall(r'PUSH_RESULT=([a-zA-Z0-9_=-]+)', log)
    try:
        if len(tokens) == 1:
            data = json.loads(Fernet(key).decrypt(tokens[0].encode(), ttl=600))
            if (isinstance(data, dict) and data.get('job_id') == job and data.get('attempt_id') == attempt
                    and isinstance(data.get('report'), dict)):
                return data['report']
    except (InvalidToken, ValueError):
        pass
    raise SafeError('主机加密回执缺失、重复、过期或与当前任务不符')


def fetch_log(api, pipeline_id, detail):
    orders = [a['params']['deployOrderId'] for stage in detail.get('stages', [])
              for j in stage['stageInfo']['jobs'] for a in j.get('actions', [])
              if a.get('type') == 'GetVMDeployOrder']
    if len(orders) != 1:
        raise SafeError('加密下发仅允许一个主机部署步骤')
    path = '/pipelines/' + api.identifier(pipeline_id) + '/deploy/' + api.identifier(orders[0])
    machines = api.request('GET', path)['deployMachineInfo']['deployMachines']
    if len(machines) != 1 or not re.fullmatch(r'[\w.:-]+', machines[0]['machineSn']):
        raise SafeError('加密下发需要单机专用主机组')
    return api.request('GET', path + '/machine/' + machines[0]['machineSn'] + '/log')['deployLog']
