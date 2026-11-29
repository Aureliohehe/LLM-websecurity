ARG PYTHON_IMAGE=python:3.12-slim-bookworm
FROM ${PYTHON_IMAGE}

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/repair
COPY requirement.txt .
RUN pip install --no-cache-dir -c requirement.txt flask pytest semgrep
COPY llm_web/__init__.py llm_web/scanner.py llm_web/
COPY llm_web/rules llm_web/rules
COPY repair_validation/runner.py repair_validation/checks.py repair_validation/

ENV HOME=/tmp XDG_CONFIG_HOME=/tmp PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1
ENTRYPOINT ["python", "-m", "repair_validation.runner"]
