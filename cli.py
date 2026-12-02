import argparse
import asyncio
import json
import os
import sys
from fastmcp import Client
from litellm import RateLimitError, acompletion

MCP_URL = os.getenv("OSINT_MCP_URL", "http://localhost:8001/mcp")


def mcp_tools_to_openai_schema(mcp_tools) -> list[dict]:
    """Convert MCP tool definitions into the universal tool format LiteLLM expects."""
    return [
        {
            "type": "function",
            "function": {
                "name": tool.name,
                "description": tool.description or "",
                "parameters": (
                    tool.input_schema if hasattr(tool, "input_schema") else tool.inputSchema
                ),
            },
        }
        for tool in mcp_tools
    ]


async def run_investigation(prompt: str, model: str, server_url: str):
    # 1. Connect to the Dockerized MCP server over Streamable HTTP
    async with Client(server_url) as mcp_client:
        mcp_tools = await mcp_client.list_tools()
        llm_tools = mcp_tools_to_openai_schema(mcp_tools)

        messages = [
            {
                "role": "system",
                "content": (
                    "You are an OSINT analyst. Use the available reconnaissance tools to gather "
                    "data on the target, then synthesize the findings into a clear, structured brief."
                ),
            },
            {"role": "user", "content": prompt},
        ]

        # 2. Agent loop: lets the model call tools (even multiple times) before answering
        while True:
            response = await acompletion(
                model=model,
                messages=messages,
                tools=llm_tools,
                tool_choice="auto",
            )
            assistant_msg = response.choices[0].message
            messages.append(assistant_msg.model_dump(exclude_none=True))

            # If the model didn't ask to run a tool, print its final answer and exit
            if not assistant_msg.tool_calls:
                print(f"\n{assistant_msg.content}\n")
                break

            # 3. Execute every tool call requested by the LLM against the Docker MCP server
            for tool_call in assistant_msg.tool_calls:
                fn_name = tool_call.function.name
                fn_args = json.loads(tool_call.function.arguments)
                print(f"[*] Calling MCP tool '{fn_name}' with {fn_args}...", file=sys.stderr)

                mcp_result = await mcp_client.call_tool(fn_name, fn_args)
                # Extract text content returned by FastMCP
                raw_output = "\n".join(
                    block.text for block in mcp_result.content if hasattr(block, "text")
                )

                # Feed the OSINT results back into the conversation for the LLM to summarize
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tool_call.id,
                        "name": fn_name,
                        "content": raw_output,
                    }
                )


def main():
    parser = argparse.ArgumentParser(description="Model-Agnostic OSINT CLI")
    parser.add_argument("query", help="Target or question (e.g. 'Investigate cloudflare.com')")
    parser.add_argument(
        "-m",
        "--model",
        default="gpt-4o-mini",
        help="LiteLLM model string (e.g. gpt-4o, claude-3-7-sonnet-latest, gemini/gemini-2.5-flash, ollama/llama3.2)",
    )
    parser.add_argument("--url", default=MCP_URL, help="MCP server URL")
    args = parser.parse_args()

    try:
        asyncio.run(run_investigation(args.query, args.model, args.url))
    except RateLimitError as error:
        parser.exit(1, f"Model request failed for {args.model} (HTTP 429). {error.message}\n")


if __name__ == "__main__":
    main()
