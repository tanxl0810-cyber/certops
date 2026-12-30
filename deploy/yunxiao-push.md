# 云效单机加密下发

适合能运行云效主机部署任务、无法访问 CertOps 的 Nginx。主机仍需连接云效。一个流水线只配置一个 VMDeploy 步骤，主机组只放一台主机。云效凭据需要触发与读取流水线、读取部署单及机器部署日志的权限。仅授予受信任的管理员编辑和执行主机脚本的权限，脚本以 root 运行。

1. 在主机安装 Python 3、OpenSSL 和 Python cryptography 包。使用系统 Python 可见的安装路径，或将独立依赖放到仅 root 可写的 /etc/certops/push-lib。将同版本 app/pipeline_client.py 安装到 /usr/local/libexec/certops-pipeline.py，属主 root，权限 0750。
2. 流水线声明三个空字符串变量 CERTOPS_JOB_ID、CERTOPS_ATTEMPT_ID、CERTOPS_PACKET。主机部署命令使用以下内容。

```sh
set -eu
test -n "${CERTOPS_JOB_ID:-}"
test -n "${CERTOPS_ATTEMPT_ID:-}"
test -n "${CERTOPS_PACKET:-}"
export CERTOPS_PACKET
/usr/bin/python3 -I /usr/local/libexec/certops-pipeline.py --job-id "$CERTOPS_JOB_ID" --attempt-id "$CERTOPS_ATTEMPT_ID"
```

3. 新建云效目标，先关闭自动部署并停用目标，勾选「云效加密下发」。填写单机标识、流水线编号、证书路径和本机 TLS 端口，保存后点击「加密下发配置」。核对脚本，将生成的 JSON 通过独立安全通道保存到主机 /etc/certops/pipeline.json，属主 root，权限 0600。不要将配置或密钥放入流水线变量。重新生成配置会使旧密钥失效。
4. 启用目标后先巡检，确认指纹与库中版本一致，再按需启用自动部署。主机仅探测本机回环地址，不配置外部健康检查 URL。任务包和回执各有 10 分钟有效期。保持双方时钟同步。任务失败后从 CertOps 重新发起，不在云效重放历史任务。
5. 巡检只下发检查参数。部署时证书和私钥随加密包传递。云效可能保存密文，请限制日志和运行参数的访问及保留期限。轮换 CertOps 主密钥后需重新配置主机。若主机密钥泄露，还需更换曾通过此密钥传输的证书私钥。
