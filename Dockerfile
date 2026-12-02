FROM python:3.12-slim

# Install uv for fast dependency installation
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

WORKDIR /app
COPY pyproject.toml uv.lock* server.py ./

# Install dependencies into the container's system environment
RUN uv pip install --system "fastmcp>=3.0.0" httpx

# Run as a non-root user for security during OSINT scraping
RUN useradd -m osintuser
USER osintuser

ENV MCP_TRANSPORT=http
ENV MCP_PORT=8001
EXPOSE 8001

CMD ["python", "server.py"]
