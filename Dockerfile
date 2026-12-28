FROM node:22-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 && rm -rf /var/lib/apt/lists/*
# CPU build of PyTorch: about 200 MB instead of several GB
RUN pip install --no-cache-dir "torch>=2.4,<2.10" --index-url https://download.pytorch.org/whl/cpu
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY pyproject.toml alembic.ini ./
COPY src src
COPY backend backend
COPY configs configs
COPY artifacts artifacts
COPY results/runs results/runs
COPY --from=web /web/dist frontend/dist
RUN useradd --create-home app && mkdir -p storage && chown app storage
USER app
ENV PYTHONPATH=/app/src:/app PYTHONUNBUFFERED=1
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && uvicorn backend.app.main:app --host 0.0.0.0 --port 8000"]
