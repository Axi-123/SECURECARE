FROM node:22-bookworm-slim AS ui
WORKDIR /ui
COPY frontend/package*.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.11-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 SECURECARE_DATA_DIR=/data/securecare
WORKDIR /app
COPY requirements-web.txt ./
RUN pip install --no-cache-dir -r requirements-web.txt && useradd --uid 10001 --no-create-home securecare
COPY securecare_api/ securecare_api/
COPY securecare_core/ securecare_core/
COPY --from=ui /ui/dist/ frontend/dist/
COPY hosted.py ./
CMD ["python", "hosted.py"]
