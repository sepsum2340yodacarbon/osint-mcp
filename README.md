# FastOSINT MCP

A fast, asynchronous OSINT reconnaissance tool built with **FastMCP** and **LiteLLM**.

It separates **data collection** (a Dockerized MCP server firing concurrent lookups) from **AI synthesis** (a lightweight, model-agnostic CLI supporting OpenAI, Anthropic Claude, Google Gemini, and local Ollama models).

---

## Architecture

```text
+-----------------------------------+        Streamable HTTP        +-----------------------------------+
|           CLI Client              |      (localhost:8001/mcp)     |      Docker MCP Server            |
|            (cli.py)               | <---------------------------> |          (server.py)              |
|                                   |                               |                                   |
|  - Holds LLM API Keys             |   1. Sends target entity      |  - Holds OSINT Data API Keys      |
|  - Translates natural language    |   2. Returns raw JSON intel   |  - Auto-detects entity type       |
|  - Synthesizes final intel brief  |                               |  - Runs parallel async lookups    |
+-----------------------------------+                               +-----------------------------------+
```

## Key Separation of Concerns
LLM API Keys (OPENAI_API_KEY, ANTHROPIC_API_KEY, GEMINI_API_KEY) stay strictly on your host machine for cli.py. The Docker container never sees them.

OSINT Data Keys (SHODAN_API_KEY, SERPER_API_KEY, etc.) are passed into the Docker container environment for server.py.

## Project Structure

```text
osint-mcp/
├── Dockerfile          # Container definition for the OSINT MCP server
├── pyproject.toml      # Python project & uv dependency configuration
├── .python-version     # Pins Python 3.12+
├── server.py           # FastMCP server running concurrent OSINT collectors
├── cli.py              # LiteLLM + FastMCP client for terminal queries
└── README.md
```

## Prerequisites
Docker (Docker Desktop or OrbStack)

uv (Python package and environment manager)

At least one LLM API key (or a local Ollama instance)

You will need the Python `uv` package to use this project. If you do not have it installed already you can use the command below (Mac only):
```bash
brew install uv
```

## Setup & Installation
1. Configure Environment Variables
   Copy the example environment file and add your API keys:

```bash
cp .env.example .env
````

2. Local Environment Setup
   Initialize the project dependencies with uv:
```bash
uv python pin 3.12
uv add "fastmcp>=3.0.0" httpx litellm
```

3. Build and Run the OSINT Docker Container
   Verify server.py binds to 0.0.0.0 when running in HTTP mode, then build and start the container:
```text
docker compose up -d --build
```
4. Verify the container is running:
```bash
docker ps
```

## Usage
Set the environment variable for your preferred AI provider and pass a natural language query to cli.py. The LLM will automatically parse your target, trigger the MCP server's investigate_entity tool, and summarize the findings.

### OpenAI
```bash
export OPENAI_API_KEY="sk-..."
uv run --env-file .env cli.py "Investigate cloudflare.com" --model gpt-4o-mini
```

### Anthropic (Claude)
```bash
export ANTHROPIC_API_KEY="sk-ant-..."
uv run --env-file .env cli.py "Check IP address 8.8.8.8" --model claude-3-7-sonnet-latest
```

### Local Models via Ollama (No API Key Required)
```bash
uv run cli.py "Check username torvalds" --model ollama/llama3.2
```

### CLI Options
```
Flag                Description                         Default

query               Natural language reconnaissance     (Required)
                    request or target entity

-m, --modelAny      LiteLLM-supported model string      gpt-4o-mini

--url               Endpoint URL of the running         http://localhost:8001/mcp
                    MCP server
```

## Current OSINT Collectors
`server.py` automatically detects the target type (`domain`, `ip`, `email`, or `username_or_org`) and fans out requests concurrently:

Domains: Certificate Transparency subdomain discovery (`crt.sh`), domain registration (RDAP), and optional Shodan DNS data. Certificate results include the earliest and latest log timestamps returned by `crt.sh` for each reported hostname. These timestamps describe log observations.

The domain lookup also queries Google Public DNS over HTTPS for A, AAAA, CNAME, MX, and NS records. It checks A, AAAA, and CNAME records for up to 10 discovered subdomains, selected alphabetically from the combined `crt.sh` and Shodan results. Each DNS lookup reports whether it found records, returned no records, returned NXDOMAIN, timed out, or failed. This collector requires no API key.

IP Addresses: Open ports, CPEs, and vulnerabilities (Shodan InternetDB) & network ownership (`RDAP`)

Emails: Domain registration checks & associated developer profile discovery

Usernames / Orgs: Public GitHub profile and repository metadata

## Managing the Container
Start the server:
```
docker compose up -d
```
Rebuild and restart after editing `server.py` or `.env`:
```
docker logs -f osint-server
```
View live server logs:
```
docker compose logs -f
```
Stop and remove the container:
```
docker compose down
```
