
## 项目描述与说明

题目：基于 LLM 与静态代码分析的 Web 漏洞检测与自动修复系统

## 建议架构

采用静态代码分析与 LLM 相结合的混合检测架构，而不是完全依赖大模型判断漏洞。

![架构图](../image/design/download.png)


这样可以形成检测、修复、验证的完整闭环。验证失败时可以进行有限次数的重新修复，最终由用户审核，而不是直接修改生产环境代码。

## 推荐技术栈

系统模块	 推荐技术
前端	   Vue 3 + TypeScript
UI 组件库	 Element Plus
后端	   Python + FastAPI
大语言模型	 GPT / DeepSeek / Qwen 等
静态代码分析	Semgrep
代码解析	 Tree-sitter / Python AST
数据存储	   SQLite
代码编辑器	  Monaco Editor
自动化测试	    Pytest
隔离测试环境	Docker
版本控制	Git
项目文档	LaTeX
工程建模	PlantUML

## 建议支持的漏洞类型
初期可以限定为 Python Web 应用，避免因为支持过多语言而导致项目范围失控。
漏洞类型	CWE 编号
SQL 注入（SQL Injection）	CWE-89
跨站脚本（XSS）	CWE-79
操作系统命令注入	CWE-78
路径遍历（Path Traversal）	CWE-22
硬编码凭据	CWE-798
不安全反序列化	CWE-502

选择这六类漏洞进行检测、修复和隔离环境下的实验验证，已经可以支撑一份内容相当丰富的课程设计报告。

## 课题的实验创新点
这个选题最大的优势，就是能够进行三组对照实验。

实验 ASAST
仅使用静态代码分析

实验 BLLM
仅使用大语言模型

实验 CHybrid
静态分析与大模型融合



对比以下实验指标：
评价指标	英文名称
准确率	Accuracy
精确率	Precision
召回率	Recall
F1 分数	F1-Score
误报率	False Positive Rate
漏洞修复成功率	Repair Success Rate
功能回归测试通过率	Regression Test Pass Rate
平均检测耗时	Average Detection Time
平均修复耗时	Average Repair Time
Token 消耗量	Token Consumption

通过实验来验证混合检测方案是否真的优于单一检测方案，而不是提前假定实验结果。这部分可以成为整篇报告的核心亮点。

