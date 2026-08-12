# repo-publication-guard

`repo-publication-guard` 是一个面向“准备公开”的源码仓库的只读安全检查器。它只使用 Python 标准库，不执行仓库代码，不输出匹配到的源码、令牌、域名、用户名或凭证值。

> English summary: A Python 3.11+ standard-library, read-only scanner for repositories that are about to become public. Findings use relative paths and redacted rule messages; JSON and SARIF are supported.

## 使用

```bash
python -m pip install -e .
repo-publication-guard PATH
repo-publication-guard PATH --json
repo-publication-guard PATH --sarif
repo-publication-guard PATH --allowlist examples/allowlist.json --strict
```

默认模式仅在发现 `error` 时返回退出码 1；`--strict` 也会让 warning 返回 1。参数错误返回 2。

## 检查范围

- 根目录 README、LICENSE、SECURITY、CONTRIBUTING 和 GitHub Actions CI。
- 嵌套 `.git`，常见 build/cache 目录，编译产物、压缩包和大文件。
- 常见 token、key、password 与私钥头模式。
- 企业/内网域名及 Windows、macOS、Linux 的绝对用户路径。
- `vendor`、`third_party` 等目录旁是否有许可证或 NOTICE 提示。

敏感规则只报告规则 ID、固定消息、相对文件路径和行号，不报告匹配内容。大文件默认阈值为 5 MiB。扫描不会跟随目录符号链接。

## Allowlist

JSON allowlist 支持：

- `ignore_rules`: 全局忽略规则 ID。
- `ignore_paths`: 按 glob 忽略路径上的所有规则。
- `ignore`: 用 `{ "rule", "path" }` 精确组合忽略。
- `allowed_binaries`: 二进制路径 glob 的简写。
- `enterprise_domains`: 需要作为私有域名检查的额外文字。
- `large_file_bytes`: 正整数阈值。

示例见 `examples/allowlist.json`。allowlist 文件自身不会被内容扫描。

## English

### Guarantees

The scanner performs directory enumeration and bounded file reads only. It never runs repository commands. Reports contain relative paths, optional line numbers, rule identifiers, and fixed redacted messages. They never contain matched source text or secret values.

### Severity policy

Nested Git metadata and likely hardcoded credentials are errors. Missing community files, generated artifacts, private references, and licensing prompts are warnings because a repository-specific explanation may make them intentional.

See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md) before reporting or changing a rule.

## License

MIT
