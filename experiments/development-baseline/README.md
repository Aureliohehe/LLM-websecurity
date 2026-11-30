# 开发集检测与修复基线

2026-11-30 使用现有六个课程开发样本各运行一次静态扫描、模型审查和混合检测，共保存 18 条记录。模型为 `deepseek-flash`，Semgrep 版本为 `1.79.0`。逐样本记录包含模型、提示词版本、样本及规则摘要。 [检测原始结果](detection.json)

| 模式 | TP / FP / TN / FN | 运行失败 | F1 | 平均检测耗时 | 总 Token（有记录的运行数） |
| --- | --- | ---: | ---: | ---: | ---: |
| 静态扫描 | 3 / 0 / 3 / 0 | 0 | 1.00 | 1,298 ms | 0（6） |
| 模型审查 | 2 / 0 / 2 / 1 | 1 | 0.80 | 493 ms | 1,260（5） |
| 混合检测 | 3 / 0 / 3 / 0 | 0 | 1.00 | 2,856 ms | 1,724（6） |

F1 和平均耗时按成功返回可计分报告的运行计算，失败单独计数。模型审查漏报了硬编码凭据阳性样本，路径遍历阴性样本的模型输出未通过 CWE、文件路径或行区间校验。该次失败的 Token 用量未记录。静态和混合在这组六个开发样本上同为满分，后续需要冻结评估集判断混合检测对检测质量的影响。

## 修复验证

两条流程都通过工作台 API 和实际隔离容器执行。Docker Engine 为 `29.1.3`，验证镜像 ID 为 `sha256:0c38f4838b36c775f4e302e373633ac1dcb312281f72c35938f20c5a7d8dcea0`。

- 通过流程使用混合检测和真实模型。候选第一次尝试通过全部六项验证，使用 335 Token。演示脚本提交批准决定后，比对下载内容与待审补丁一致。 [扫描报告](approved-scan.json) · [修复报告](approved-repair.json) · [已批准补丁](approved.patch)
- 失败流程使用静态扫描和模拟模型响应，提供一份语法不完整的受控候选。两次尝试均在容器中通过业务基线与补丁应用，随后停在语法检查。补丁下载接口返回 HTTP 409。报告中的模型名来自服务配置，候选由演示脚本提供。 [扫描报告](failed-scan.json) · [修复报告](failed-repair.json)

## 复跑

在仓库根目录配置模型凭据并准备 `llm-web-repair:local` 后，运行以下命令。每次修复演示使用独立的临时数据库。

```bash
baseline_output=$(mktemp -d)
.venv/bin/python -m llm_web evaluate --mode all > "$baseline_output/detection.json"
PYTHONPATH=. .venv/bin/python experiments/development-baseline/run_repair_smoke.py "$baseline_output/repair"
```

检测命令在部分运行失败时仍会写出完整 JSON，并以状态码 `1` 退出。修复演示在两条流程达到预期结果时以状态码 `0` 退出。服务端模型输出和运行耗时可能随运行变化。
