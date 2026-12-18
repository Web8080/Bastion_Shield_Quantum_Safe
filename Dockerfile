# Author: Victor Ibhafidon in collaboration with Muse
FROM python:3.12-slim
WORKDIR /app
COPY app ./app
COPY README.md ./
RUN mkdir -p data && useradd --create-home appuser && chown -R appuser /app
USER appuser
EXPOSE 8790
HEALTHCHECK --interval=30s --timeout=5s CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8790/api/health')"
CMD ["python3", "app/server.py", "--host", "0.0.0.0", "--port", "8790"]
