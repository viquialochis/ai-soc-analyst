FROM python:3.12-slim
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir .
ENV LLM_PROVIDER=mock
ENTRYPOINT ["python", "-m", "soc_analyst"]
