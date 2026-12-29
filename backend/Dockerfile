FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
WORKDIR /srv
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.dev.lock .
RUN pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements.dev.lock && pip check
COPY app/ app/
COPY migrations/ migrations/
COPY tests/ tests/
COPY dev_api.py .
USER 10001:10001
CMD ["python", "-m", "uvicorn", "dev_api:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
