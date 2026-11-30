# Web 源码安全检测

默认模式使用本地 Semgrep 规则扫描 Python 源码。课程检测覆盖六类代表性代码形态，包括硬编码凭据（CWE-798）、SQL 注入（CWE-89）、路径遍历（CWE-22）、跨站脚本（CWE-79）、操作系统命令注入（CWE-78）和不安全反序列化（CWE-502）。Semgrep 遥测和版本检查关闭，扫描超时为 60 秒。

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

## 模型检测与批量评估

`scan` 支持 `--mode sast|llm|hybrid`。默认使用 `sast`。`llm` 只运行模型审查，`hybrid` 将静态告警作为模型上下文，并在报告中用 `sources` 标识两路均命中的告警。模型模式会将已登记且内容校验通过的课程样例发到你配置的服务。虚构凭据原值在发送前会替换为占位符。

环境中已有 `DEEPSEEK_API_KEY` 时，可直接在 `llm` 和 `hybrid` 模式使用 DeepSeek。默认调用官方 `https://api.deepseek.com` 的 `deepseek-flash`，启用 JSON 输出并关闭思考模式。可通过 `LLM_WEB_MODEL` 覆盖模型名称。 [DeepSeek API 文档](https://api-docs.deepseek.com/) · [JSON 输出](https://api-docs.deepseek.com/guides/json_mode/)

若使用 vLLM 等其他兼容 Chat Completions 的服务，请配置下列三个变量。API 基础地址应包含服务要求的版本路径，例如 `/v1`。

| 环境变量 | 用途 |
| --- | --- |
| `LLM_WEB_API_BASE` | 模型服务的 HTTPS 基础地址。本地回环服务可使用 HTTP。 |
| `LLM_WEB_MODEL` | 服务端的模型标识。 |
| `LLM_WEB_API_KEY` | 显式配置的服务所用的 API 密钥。若显式指定 DeepSeek 官方地址，此变量优先于 `DEEPSEEK_API_KEY`。 |

```bash
.venv/bin/python -m llm_web scan fixtures/hardcoded-credential/negative --mode llm
.venv/bin/python -m llm_web scan fixtures/hardcoded-credential/positive --mode hybrid
.venv/bin/python -m llm_web evaluate --mode sast
.venv/bin/python -m llm_web evaluate --mode all
```

`evaluate` 使用仓库内 12 个开发样本和人工标注。`--mode all` 运行三组，仅运行本地扫描可选用 `--mode sast`。批量报告包含整体与分 CWE 指标、逐样本运行记录、规则和样本摘要。失败单独计数，指标分母为零时写入 `null`。任一运行失败时，批量入口仍输出报告，并以退出码 `1` 提示。正式效果比较使用后续冻结的评估集。 [开发集基线及复跑说明](experiments/development-baseline/README.md)

默认 `--split development` 使用开发集。`--split evaluation` 使用已登记的 36 个独立评估样本，并在运行前核对冻结配置。运行前还会校验项目分组、文件摘要和标注行区间。同一个 `project_id` 及其所有版本必须属于同一集合。校验失败时，整个批次会在静态扫描和模型调用前停止。工作台和普通模型扫描继续使用开发样本。 [独立评估集与冻结说明](experiments/frozen-evaluation/README.md)

每组的计划数、计分数和覆盖率与 F1 一同报告。多模式运行另提供 `common_success`，按所有指定模式都成功返回报告的样本重新汇总，便于核对同一批样本上的指标。报告同时包含数据集、规则和提示词摘要，逐条记录模型标识与失败阶段。

## 生成并验证候选补丁

先构建本地验证镜像，再扫描已登记的课程样例。补丁生成与隔离验证目前覆盖 CWE-22、CWE-89 和 CWE-798。CWE-78、CWE-79 和 CWE-502 的课程样本可用于检测和证据查看。`--finding-index` 从 `0` 开始，指向扫描报告中的一条告警。修复复用上文的模型配置。

```bash
docker build -f repair_validation/Dockerfile -t llm-web-repair:local .
.venv/bin/python -m llm_web scan fixtures/hardcoded-credential/positive --mode hybrid > scan.json
.venv/bin/python -m llm_web repair fixtures/hardcoded-credential/positive \
  --report scan.json --finding-index 0 --output-dir repair-example
```

若在 WSL 中通过 Windows 的 `docker.exe` 连接 Docker Desktop，可从标准输入传入构建上下文。

```bash
tar -cf - requirement.txt llm_web/__init__.py llm_web/scanner.py llm_web/rules \
  repair_validation/Dockerfile repair_validation/runner.py repair_validation/checks.py \
  | docker.exe build -f repair_validation/Dockerfile -t llm-web-repair:local -
```

Docker Hub 限流时，可在构建命令中加入 `--build-arg PYTHON_IMAGE=public.ecr.aws/docker/library/python:3.12-slim-bookworm`。 [Docker 官方 Python 镜像](https://gallery.ecr.aws/docker/library/python)

命令在新建的输出目录保存 `repair.json` 和已生成的 `candidate.patch`。容器检查业务基线、补丁应用、Python 语法、Semgrep 复检、业务回归及防护断言。候选通过全部检查后以 `pending_review` 返回，退出码为 `0`。其它状态返回 `1`，报告记录停止阶段和每次尝试。原样本目录用于读取已审核快照。 [第三步实施计划](docs/step-03-plan.md)

## 启动本地 Web 工作台

安装 Python 依赖后，使用 Node.js 22.12 或更新的 LTS 版本构建前端，从仓库根目录启动一个 Uvicorn 实例。 [Vite 环境要求](https://vite.dev/guide/)

```bash
npm --prefix frontend ci
npm --prefix frontend run build
.venv/bin/uvicorn llm_web.web:app --host 127.0.0.1 --port 8000
```

打开 `http://127.0.0.1:8000`。选择实例样本和扫描模式，提交扫描并选中告警。静态扫描可直接运行。模型审查和补丁生成使用 `DEEPSEEK_API_KEY` 或兼容服务配置，补丁验证需要上文构建的 Docker 镜像。候选通过验证后可在界面批准或拒绝，批准后可以下载补丁。

工作台按 CWE 显示默认风险等级。CWE-78、CWE-89 和 CWE-502 为严重，CWE-22 为高危，CWE-79 和 CWE-798 为中危。任务列表显示已评级告警中的最高等级，详情和下载报告显示每条告警的等级。既有任务沿用同一套规则，无需重新扫描。

混合检测报告保留 Semgrep 和模型各自的命中行区间。模型返回受支持的依据代码时，工作台显示对应的说明。实例样本在校验扫描快照后可查看命中附近最多 11 行的脱敏代码。上传任务完成后清理源码，详情保留文件和行号供定位。

也可以从首页点「上传代码」，或在「新建扫描」里切换代码来源。支持单个 `.py` 文件或包含 Python 源码的 `.zip`，其大小上限分别为 1 MB 和 10 MiB。ZIP 最多含 1000 个条目，纳入扫描的 Python 文件解压后合计最多 20 MiB。上传任务默认使用本地 Semgrep 静态扫描。选择模型审查或混合检测并开始扫描后，上传的 Python 源码会发送给配置的模型服务。告警、相对路径和报告可在扫描详情里查看。候选补丁生成仅适用于已登记的实例样本。

API 调用可向 `POST /api/tasks/upload` 发送 `multipart/form-data`，在 `file` 字段提供一个文件，在可选的 `mode` 字段指定 `sast`、`llm` 或 `hybrid`。省略 `mode` 时使用 `sast`。接口返回 HTTP 202 和任务 ID，可通过原有的任务详情和报告接口读取结果。

SQLite 默认写入仓库根目录的 `llm-web.sqlite3`，可通过 `LLM_WEB_DB` 指定路径。任务历史、报告和审核结果会在重启后保留。开发界面时可在 API 运行期间执行 `npm --prefix frontend run dev`，Vite 会将 `/api` 请求代理到本机的 `8000` 端口。 [第四步实施计划](docs/step-04-plan.md)

顶部导航提供工作台、扫描任务、漏洞中心、补丁审查和实验评估。漏洞中心聚合已有告警，补丁审查复用候选差异、隔离检查和批准下载流程。实验评估读取已归档的冻结检测与开发集修复报告，也可排队运行三种模式的开发集对照。对照使用服务环境中的模型配置和固定规则。

系统设置可保存实例样本的默认扫描模式与工作台报告的 CWE 范围。内置扫描和隔离复检规则仍按固定配置运行。模型地址、模型名、输出 Token 上限及密钥的工作台覆盖仅在当前服务会话生效。密钥只驻留服务内存，设置接口仅返回是否已配置。主题保存在当前浏览器。

## 测试

```bash
.venv/bin/python -m pytest -q
```

[样本标注](fixtures/hardcoded-credential/manifest.json) · [设计草案](docs/design.md) · [项目总规划](docs/project-plan.md) · [第一步实施计划](docs/step-01-plan.md) · [第二步实施计划](docs/step-02-plan.md)
