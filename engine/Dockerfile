FROM python:3.11-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1
COPY engine/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY triage/ ./triage/
COPY engine/consumer.py ./consumer.py
CMD ["python", "consumer.py"]
