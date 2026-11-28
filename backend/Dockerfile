# Production Dockerfile for SecureShield AI Backend
FROM python:3.11-slim

# Set environment variables (secrets like API_KEY and GOOGLE_CLIENT_ID must be provided at runtime)
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ENVIRONMENT=production \
    PORT=10000

WORKDIR /app

# Install system dependencies needed for OpenCV and OCR in headless Linux
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libgl1 \
    libglib2.0-0 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install python dependencies
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy application source code
COPY . /app

# Expose port (Render defaults to 10000, local defaults to 8000)
EXPOSE 8000 10000

# Start production server using uvicorn binding to 0.0.0.0 and dynamic $PORT
CMD ["sh", "-c", "uvicorn main:app --host 0.0.0.0 --port ${PORT:-10000}"]
