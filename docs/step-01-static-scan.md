# 第一阶段开发记录：本地静态扫描

本阶段实现了从本地 Python 源码目录到 Semgrep 告警报告的流程。对应系统架构中的代码输入、预处理和静态分析模块，为后续 LLM 检测和结果融合提供统一的告警格式。 [第一步实施计划](../step-01-plan.md) · [系统架构图](../image/design/download.svg)

## 已实现的功能

| 环节 | 实现 |
| --- | --- |
| 命令行 | `scan` 子命令接收一个本地项目目录，将 JSON 报告写到标准输出。 |
| 源码筛选 | 递归查找目录内的普通 `.py` 文件，跳过符号链接、虚拟环境和缓存目录。报告中的文件路径相对于被扫描目录。 |
| 规则检测 | 使用仓库内置的 CWE-798 规则，识别常见凭据变量被直接赋予简单非空字符串的情况。关闭 Semgrep 遥测和版本检查，扫描超时设为 60 秒。 |
| 报告转换 | 输出 `schema_version`、`scanned_files` 和 `findings`。每条告警记录 CWE、相对路径、起止行、来源、规则 ID 和说明，省略凭据原值。 |
| 失败处理 | 无效目录、无可扫描文件、超时、扫描不完整和 Semgrep 错误会返回非零退出码，错误写到标准错误。扫描成功且无命中时返回空 `findings`。 |

[CLI 入口](../llm_web/__main__.py) · [扫描实现](../llm_web/scanner.py) · [CWE-798 规则](../llm_web/rules/hardcoded-credential.yml)

## 样本和标注来源

两个样本是为课程实践编写的同一个 Flask 示例的两个版本，均归入开发集。它们共享 `/health` 接口，用于检查规则是否区分这两种凭据来源。

| 样本 | 凭据来源 | 实际扫描结果 |
| --- | --- | --- |
| 阳性 | 将虚构测试字符串赋给 `api_token`。 | 在 `app.py` 第 4 行命中一条 CWE-798。 |
| 阴性 | 通过 `os.environ.get()` 读取环境变量。 | 扫描成功，告警为空。 |

人工预期结果存放在 `manifest.json` 中，包含样本编号、项目来源、数据划分、CWE、阳性状态和标注位置。测试读取标注来核对输出，扫描器读取本地源码和规则。 [样本标注](../fixtures/hardcoded-credential/manifest.json)

## 复现与验收

安装 [依赖](../requirement.txt) 后，在仓库根目录运行以下命令。传给 `scan` 的最后一个参数是被扫描目录。

```bash
.venv/bin/python -m llm_web scan fixtures/hardcoded-credential/positive
.venv/bin/python -m llm_web scan fixtures/hardcoded-credential/negative
.venv/bin/python -m pytest -q
```

验收结果为 10 项测试通过。测试覆盖阳性和阴性输出、目录过滤、重复扫描一致性、无效输入、超时、Semgrep 执行错误，以及无效或不完整的扫描报告。 [测试用例](../tests/test_scanner.py) · [安装说明和 JSON 示例](../README.md)
