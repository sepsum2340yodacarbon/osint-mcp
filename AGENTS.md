# Repository Guidelines

## Project Structure

- `server.py` defines the FastMCP server, target classification, and asynchronous collectors for Certificate Transparency, RDAP, Shodan, and GitHub.
- `cli.py` connects to the MCP server and uses LiteLLM to turn tool results into a brief. Keep collection logic in the server and model integration in the CLI.
- `pyproject.toml` and `uv.lock` track Python dependencies. `Dockerfile` and `docker-compose.yml` define the containerized server. `README.md` covers setup and usage. There are currently no test or asset directories.

## Build and Development

- `uv sync --locked` installs the host dependencies from the lockfile. The repository pins Python 3.12.
- `cp .env.example .env` initializes local configuration on a fresh checkout.
- `docker compose up -d --build` builds and starts the server. Use `docker compose logs -f osint-server` to inspect its output.
- `uv run cli.py "Investigate example.com" --model gpt-4o-mini` runs the CLI against the default endpoint at `http://localhost:8001/mcp`. Use `--url` to select a different endpoint.

## Coding Style

Use four-space indentation and `snake_case` for functions and variables. Follow the existing type annotations and use uppercase names for module-level configuration constants. Keep collector requests asynchronous, set explicit timeouts, and return source-specific errors so one failed lookup can coexist with successful results. The repository has no configured formatter or linter.

## Testing

There is no configured test framework or coverage threshold. Run `uv run python -m py_compile cli.py server.py` for a syntax check. For integration changes, exercise the affected target type through the MCP tool or CLI and verify the returned data and error handling. Note which paths require credentials or live services.

## Commits and Pull Requests

Recent commits use short, imperative subjects such as `Add uv installation command to README.md`. Describe the behavior changed and the checks you ran in the pull request. Link related issues when available and document changes to configuration or tool output.

## Credentials

Keep secrets out of Git. Compose loads the full `.env` into the server container, so keep LLM credentials in the host shell environment. Put the optional `SHODAN_API_KEY` in the server environment when needed.
