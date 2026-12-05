FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY qdsguard ./qdsguard
COPY tests ./tests
RUN pip install --no-cache-dir ".[plots]"
EXPOSE 8790
# bind to all interfaces inside the container; publish with -p 8790:8790
CMD ["qdsguard", "serve", "--host", "0.0.0.0", "--port", "8790"]
