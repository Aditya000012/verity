# VERITY — Self-contained container deployment (Python 3.14 + Streamlit Enterprise Workbench)
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VERITY_DB_PATH=/data/verity.db \
    STREAMLIT_SERVER_HEADLESS=true

WORKDIR /app

RUN mkdir -p /data

COPY pyproject.toml README.md streamlit_app.py ./
COPY .streamlit ./.streamlit
COPY policies ./policies
COPY data ./data
COPY src ./src

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir ".[dashboard]"

EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=3).read().strip() == b'ok'"

CMD ["streamlit", "run", "streamlit_app.py", "--server.port=8501", "--server.address=0.0.0.0", "--server.headless=true"]
