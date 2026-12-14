# pqscope

[English](README.md) · **简体中文**

[![ci](https://github.com/xuange-hu/pqscope/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/pqscope/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)


> **后量子密码迁移** · 零依赖 · 证据式输出 · 两种格式同一结论

## 定位（一句话）
扫描源码里的 RSA/ECDSA/DH 用法，按「算法风险 + 长期密钥 + 外部暴露面」给出迁移优先级和 NIST PQC 替代方案。

## 市场痛点
NIST FIPS 203/204 已定稿，但工程里没人知道哪些算法走到量子不安全路径；迁移没有清单就无法排期。

## 安装

```bash
git clone https://github.com/xuange-hu/pqscope
cd pqscope
pip install -e .
pqscope --help
```

装完就有 `pqscope` 命令；也可以不装，直接 `python -m pqscope`。

## 三步跑通

```bash
cd pqscope
python -m pqscope demo --dir demo-out --format text
```

真实输出（本机实跑，exposure 是启发式分数）：

```text
pqscope report
  files scanned : 1
  findings      : 3  agility score: 43/100
  [critical] PQ001 tls.py:2 RSA+long_lived_key exposure=7
             -> ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204) [FIPS 203/204]
             evidence: key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
  [critical] PQ002 tls.py:4 ECDSA/ECC+long_lived_key exposure=7
             -> ML-DSA-65 (FIPS 204) [FIPS 204]
             evidence: sig = private_key.sign(data, ec.ECDSA(hashes.SHA256()))
  [high    ] PQ001 tls.py:1 RSA exposure=5
             -> ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204) [FIPS 203/204]
             evidence: from cryptography.hazmat.primitives.asymmetric import rsa
  note: exposure is a heuristic (algorithm risk + long-lived key + external surface), not a CVE score
```

`+long_lived_key` 把 5 分抬到 7 分：同一段 RSA 在一次性会话里是 5，在长期证书里是 7。分数是排序工具，不是合规结论。

不传 `--format` 默认 text；传 `--format json` 得到结构化结果，两种格式**共用同一 Report**，结论一致。
`--fail-on` 可设门禁（默认 none，不拦截）；有发现时按严重级返回 exit 1。

## 配置文件
`config/example.yaml` 给出关键可调参数（本工具本体零依赖，配置示例用于说明可调维度与集成方式）。

## 验证标准

```bash
PYTHONPATH=src python -m pytest -q -o addopts=
```

- 全部测试通过（本仓 8 项）
- text 与 json 的 finding 数与规则号一致
- demo 在干净目录可复现，输出含真实证据行
- 空输入必须产出可见 note（「无发现 ≠ 安全」）

## 设计身份

1. **证据可复核**：每条结论带行号 + 原始证据行，能自己验证而非被信任。
2. **静默即失败**：无命中时显式说明检测边界，不让用户误以为通过即安全。
3. **异常兜底宽**：解析失败给明确错误，不吞掉、不裸栈。

## 可扩展方向
解析证书链与 TLS 配置；接入 SBOM 做密码依赖清单；对接 crypto-agility 仪表盘

## 许可
MIT · xuange-hu

## 同一支工具箱

单点工具各自好用，合起来才是流程：[seclint](https://github.com/xuange-hu/seclint)
按文件名把配置分派给十个审计器（Dockerfile / compose / .env / TLS / sshd /
sudoers / crontab / GitHub Actions / 密钥 / 镜像层），把各自的 SARIF 归并成一份报告，
并标出「两个不共享代码的引擎在同一行上都反对」的那几行。

其余工具：`entropy-lens`（熵扫描）、`jwt-forensics`（JWT 拆解）、
`gitscrub`（历史里的密钥）、`constant-time-audit`（时序侧信道候选点）、
`blast-radius`（凭据可达性）、`attest-chain`（声明与产物一致）、
`policy-ce-engine`（工具调用序列策略）、`prompt-inject-lint` / `mnemovet`
（注入诱导模式）、`sbom-poison-diff`（SBOM 投毒信号）、`pqscope`（后量子迁移）、
`ctwatch`（CT 新证书）、`bpfwarden`（eBPF 静态审计）、`workflowlint`（CI 配置）。

全库索引在 [@xuange-hu](https://github.com/xuange-hu)。
