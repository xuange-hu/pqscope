# pqscope · 设计说明

## 定位
扫描源码里的 RSA/ECDSA/DH 用法，按「算法风险 + 长期密钥 + 外部暴露面」给出迁移优先级和 NIST PQC 替代方案。

## 核心机制
RSA + ECDSA 命中，root signing key + TLS 放大器使 exposure=7，映射 ML-KEM-768 / ML-DSA-65

## 数据流
输入 → 解析/归一 → 规则匹配/状态机 → Report（单一数据源） → text/json 两种渲染。

## 约定
- 两格式同结论：渲染层只读同一个 Report，不各自判断。
- 静默可见：无 finding 时写 note 说明检测边界。
- 零第三方依赖：全部用 Python 标准库实现解析器。

## 后续
解析证书链与 TLS 配置；接入 SBOM 做密码依赖清单；对接 crypto-agility 仪表盘
