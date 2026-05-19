FROM python:3.12-slim

WORKDIR /app

COPY meli_api/requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt

COPY meli_api/ /app/meli_api/
COPY modelo/artefactos/ /app/modelo/artefactos/

EXPOSE 8000

CMD ["uvicorn", "meli_api.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
