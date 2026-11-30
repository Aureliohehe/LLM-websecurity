# 六类 CWE 独立评估集

本版共 18 对课程自编样本，包含 18 个阳性和 18 个阴性。每对使用同一项目编号，各项目与 12 个开发样本的项目均分开。评估样本中的代码分支仅供源代码分析，加载模块时不执行。标注位置来自对应源码语句，项目编号、标签、行号和文件摘要见各类样本清单。

| CWE | 项目数 | 阳性 | 阴性 | 样本清单 |
| --- | ---: | ---: | ---: | --- |
| CWE-22 · 路径遍历 | 3 | 3 | 3 | [清单](../../fixtures/path-traversal/manifest.json) |
| CWE-78 · 操作系统命令注入 | 3 | 3 | 3 | [清单](../../fixtures/command-injection/manifest.json) |
| CWE-79 · 跨站脚本 | 3 | 3 | 3 | [清单](../../fixtures/cross-site-scripting/manifest.json) |
| CWE-89 · SQL 注入 | 3 | 3 | 3 | [清单](../../fixtures/sql-injection/manifest.json) |
| CWE-502 · 不安全反序列化 | 3 | 3 | 3 | [清单](../../fixtures/unsafe-deserialization/manifest.json) |
| CWE-798 · 硬编码凭据 | 3 | 3 | 3 | [清单](../../fixtures/hardcoded-credential/manifest.json) |

## 冻结校验

冻结记录保存样本和标注摘要、规则、Semgrep 版本、提示词、评估相关代码摘要、模型标识、服务地址摘要、请求参数和超时。本版使用 Semgrep `1.79.0` 与 `deepseek-flash`，检测提示词版本为 `python-review-v4`。 [冻结记录](freeze.json)

从仓库根目录执行以下命令可以核对冻结记录。该操作只校验样本和配置，无需模型凭据。

```bash
.venv/bin/python -m llm_web evaluate --split evaluation --check-only
```

若以后建立新的独立评估版本，`freeze-evaluation --output <新路径>` 可生成新的记录，并保留原始冻结文件。正式评估时用 `--freeze-file <对应路径>` 指定该版本。

## 正式评估

2026-11-30 已完成正式三组对照，共保存 108 条计划运行记录，并用评估清单独立复算结果。三种模式各运行 36 个样本，三组共同成功的样本有 29 个。 [结果与案例复核](results.md) · [原始报告](detection-report.json)

```bash
.venv/bin/python -m llm_web evaluate --split evaluation --mode all > evaluation-report.json
```
