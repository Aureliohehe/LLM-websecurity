# Web 源码安全检测

当前版本提供本地 Python 源码目录扫描。内置一条 CWE-798 规则，识别常见凭据变量直接赋值为简单非空字符串的情况。使用本地规则，关闭 Semgrep 遥测及版本检查。扫描超时为 60 秒。

## 安装和运行

在仓库根目录执行以下命令。

```bash
uv venv --python 3.12
uv pip sync requirement.txt
.venv/bin/python -m llm_web scan fixtures/hardcoded-credential/positive
```

阳性样本输出如下。

```json
{
  "schema_version": 1,
  "scanned_files": ["app.py"],
  "findings": [
    {
      "cwe_id": "CWE-798",
      "path": "app.py",
      "start_line": 4,
      "end_line": 4,
      "source": "semgrep",
      "rule_id": "python-hardcoded-credential",
      "message": "凭据相关变量直接使用了非空字符串字面量。"
    }
  ]
}
```

扫描成功时退出码为 `0`。将目录替换为 `fixtures/hardcoded-credential/negative` 可得到空的 `findings`。输入无效、扫描不完整或 Semgrep 执行失败时，命令返回非零退出码并向标准错误输出说明。

## 测试

```bash
.venv/bin/python -m pytest -q
```

[样本标注](fixtures/hardcoded-credential/manifest.json) · [设计草案](docs/design.md) · [项目总规划](docs/project-plan.md) · [第一步实施计划](docs/step-01-plan.md)
