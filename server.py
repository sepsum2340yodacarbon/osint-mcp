import asyncio
import os
import re
import sys
from typing import Any
import httpx
from fastmcp import FastMCP

mcp = FastMCP(name="FastOSINT")

SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "").strip()
DNS_SUBDOMAIN_LIMIT = 10
DNS_RECORD_TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "NS": 2}
HOSTNAME_PATTERN = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
)


def detect_entity_type(target: str) -> str:
    """Classify the input string as an email, IP address, domain, or username/org."""
    cleaned_target = target.strip()
    if re.match(r"^[^@]+@[^@]+\.[^@]+$", cleaned_target):
        return "email"
    if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", cleaned_target):
        return "ip"
    if re.match(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$", cleaned_target):
        return "domain"
    return "username_or_org"


async def fetch_crtsh(http_client: httpx.AsyncClient, domain: str) -> dict[str, Any]:
    """Query Certificate Transparency logs for subdomains."""
    try:
        response = await http_client.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            timeout=8.0,
        )
        if response.status_code != 200:
            return {"source": "crt.sh", "error": f"HTTP {response.status_code}"}

        observations: dict[str, dict[str, str | None]] = {}
        for entry in response.json():
            timestamp = entry.get("entry_timestamp")
            for name in (entry.get("name_value") or "").splitlines():
                hostname = name.strip().lower().removesuffix(".")
                if hostname != domain and not hostname.endswith(f".{domain}"):
                    continue
                if len(hostname) > 253 or not HOSTNAME_PATTERN.fullmatch(hostname):
                    continue
                observation = observations.setdefault(
                    hostname, {"first_seen": None, "last_seen": None}
                )
                if timestamp:
                    observation["first_seen"] = min(observation["first_seen"] or timestamp, timestamp)
                    observation["last_seen"] = max(observation["last_seen"] or timestamp, timestamp)

        unique_subdomains = sorted(observations.keys() - {domain})
        reported_names = ([domain] if domain in observations else []) + unique_subdomains[:50]
        return {
            "source": "crt.sh",
            "subdomain_count": len(unique_subdomains),
            "subdomains": unique_subdomains[:50],
            "certificate_observations": {name: observations[name] for name in reported_names},
        }
    except Exception as error:
        return {"source": "crt.sh", "error": str(error)}


async def fetch_dns_record(
    http_client: httpx.AsyncClient, hostname: str, record_type: str
) -> dict[str, Any]:
    """Resolve one public DNS record type and preserve its lookup outcome."""
    try:
        response = await http_client.get(
            "https://dns.google/resolve",
            params={"name": hostname, "type": record_type, "edns_client_subnet": "0.0.0.0/0"},
            timeout=4.0,
        )
        response.raise_for_status()
        payload = response.json()
        status = payload["Status"]
        if status == 3:
            return {"status": "nxdomain"}
        if status != 0 or payload.get("TC"):
            return {"status": "error", "dns_status": status, "truncated": bool(payload.get("TC"))}
        records = [
            {"name": answer["name"], "value": answer["data"]}
            for answer in payload.get("Answer", [])
            if answer["type"] == DNS_RECORD_TYPES[record_type]
        ]
        return {"status": "ok" if records else "no_data", "records": records}
    except httpx.TimeoutException:
        return {"status": "timeout"}
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as error:
        return {"status": "error", "error": str(error)}


async def fetch_dns(
    http_client: httpx.AsyncClient, hostname: str, record_types: tuple[str, ...]
) -> dict[str, Any]:
    results = await asyncio.gather(
        *(fetch_dns_record(http_client, hostname, record_type) for record_type in record_types)
    )
    return dict(zip(record_types, results))


async def fetch_rdap(
    http_client: httpx.AsyncClient,
    target: str,
    entity_kind: str,
) -> dict[str, Any]:
    """Query RDAP (modern WHOIS) for domain or IP registration metadata."""
    try:
        response = await http_client.get(
            f"https://rdap.org/{entity_kind}/{target}",
            follow_redirects=True,
            timeout=6.0,
        )
        if response.status_code != 200:
            return {"source": "rdap", "error": f"HTTP {response.status_code}"}

        rdap_payload = response.json()
        return {
            "source": "rdap",
            "handle": rdap_payload.get("handle"),
            "status": rdap_payload.get("status", []),
            "events": rdap_payload.get("events", []),
        }
    except Exception as error:
        return {"source": "rdap", "error": str(error)}


async def fetch_shodan_host(http_client: httpx.AsyncClient, ip_address: str) -> dict[str, Any]:
    """Query Shodan Host API if SHODAN_API_KEY is set; fallback to free InternetDB."""
    if not SHODAN_API_KEY:
        try:
            response = await http_client.get(
                f"https://internetdb.shodan.io/{ip_address}",
                timeout=5.0,
            )
            if response.status_code != 200:
                return {"source": "shodan_internetdb", "status": "no_data"}
            return {"source": "shodan_internetdb", "data": response.json()}
        except Exception as error:
            return {"source": "shodan_internetdb", "error": str(error)}

    try:
        response = await http_client.get(
            f"https://api.shodan.io/shodan/host/{ip_address}",
            params={"key": SHODAN_API_KEY},
            timeout=8.0,
        )
        if response.status_code != 200:
            return {
                "source": "shodan_host",
                "error": f"HTTP {response.status_code}: {response.text[:200]}",
            }

        shodan_host_data = response.json()
        service_summaries = []
        for service_entry in shodan_host_data.get("data", [])[:20]:
            raw_banner = service_entry.get("data") or ""
            service_summaries.append({
                "port": service_entry.get("port"),
                "transport": service_entry.get("transport"),
                "product": service_entry.get("product"),
                "version": service_entry.get("version"),
                "banner_snippet": raw_banner[:200].strip(),
            })

        return {
            "source": "shodan_host",
            "ip": shodan_host_data.get("ip_str"),
            "org": shodan_host_data.get("org"),
            "isp": shodan_host_data.get("isp"),
            "asn": shodan_host_data.get("asn"),
            "os": shodan_host_data.get("os"),
            "country": shodan_host_data.get("country_name"),
            "city": shodan_host_data.get("city"),
            "hostnames": shodan_host_data.get("hostnames", []),
            "domains": shodan_host_data.get("domains", []),
            "ports": shodan_host_data.get("ports", []),
            "vulns": shodan_host_data.get("vulns", []),
            "services": service_summaries,
        }
    except Exception as error:
        return {"source": "shodan_host", "error": str(error)}


async def fetch_shodan_domain(http_client: httpx.AsyncClient, domain: str) -> dict[str, Any]:
    """Query Shodan DNS Domain API for subdomains and DNS records."""
    if not SHODAN_API_KEY:
        return {"source": "shodan_dns", "skipped": "No SHODAN_API_KEY configured"}

    try:
        response = await http_client.get(
            f"https://api.shodan.io/dns/domain/{domain}",
            params={"key": SHODAN_API_KEY},
            timeout=8.0,
        )
        if response.status_code != 200:
            return {
                "source": "shodan_dns",
                "error": f"HTTP {response.status_code}: {response.text[:200]}",
            }

        shodan_domain_data = response.json()
        dns_records = [
            {
                "subdomain": dns_record.get("subdomain"),
                "type": dns_record.get("type"),
                "value": dns_record.get("value"),
            }
            for dns_record in shodan_domain_data.get("data", [])[:50]
        ]
        return {
            "source": "shodan_dns",
            "domain": shodan_domain_data.get("domain"),
            "tags": shodan_domain_data.get("tags", []),
            "subdomains": shodan_domain_data.get("subdomains", [])[:50],
            "dns_records": dns_records,
        }
    except Exception as error:
        return {"source": "shodan_dns", "error": str(error)}


async def check_github_user(http_client: httpx.AsyncClient, username: str) -> dict[str, Any]:
    """Check public GitHub profile metadata for a given username."""
    try:
        response = await http_client.get(
            f"https://api.github.com/users/{username}",
            timeout=5.0,
        )
        if response.status_code != 200:
            return {"source": "github", "found": False}

        github_profile = response.json()
        return {
            "source": "github",
            "found": True,
            "name": github_profile.get("name"),
            "bio": github_profile.get("bio"),
            "company": github_profile.get("company"),
            "location": github_profile.get("location"),
            "public_repos": github_profile.get("public_repos"),
            "url": github_profile.get("html_url"),
        }
    except Exception as error:
        return {"source": "github", "error": str(error)}


@mcp.tool(
    annotations={
        "title": "Rapid OSINT Entity Recon",
        "readOnlyHint": True,
        "openWorldHint": True,
    }
)
async def investigate_entity(target: str) -> dict[str, Any]:
    """
    Run rapid, concurrent OSINT reconnaissance on a domain, IP address, email, or username/org.
    Automatically detects the entity type and fans out queries across multiple intelligence sources.
    """
    entity_type = detect_entity_type(target)
    print(f"[FastOSINT] Investigating {target} ({entity_type})", file=sys.stderr)

    async with httpx.AsyncClient(headers={"User-Agent": "FastOSINT-MCP/1.0"}) as http_client:
        collector_tasks = []

        if entity_type == "domain":
            domain = target.strip().lower()
            collector_tasks.extend([
                fetch_crtsh(http_client, domain),
                fetch_rdap(http_client, domain, "domain"),
                fetch_shodan_domain(http_client, domain),
                fetch_dns(http_client, domain, tuple(DNS_RECORD_TYPES)),
            ])
        elif entity_type == "ip":
            collector_tasks.extend([
                fetch_shodan_host(http_client, target),
                fetch_rdap(http_client, target, "ip"),
            ])
        elif entity_type == "email":
            email_domain = target.split("@")[-1]
            email_username = target.split("@")[0]
            collector_tasks.extend([
                fetch_rdap(http_client, email_domain, "domain"),
                fetch_shodan_domain(http_client, email_domain),
                check_github_user(http_client, email_username),
            ])
        else:
            normalized_username = target.lstrip("@").replace(" ", "")
            collector_tasks.append(check_github_user(http_client, normalized_username))

        raw_results = await asyncio.gather(*collector_tasks, return_exceptions=True)

        if entity_type == "domain":
            apex_dns = raw_results.pop()
            subdomains = set()
            for result in raw_results:
                if not isinstance(result, dict):
                    continue
                for name in result.get("subdomains", []):
                    hostname = name.strip().lower().removesuffix(".")
                    if result["source"] == "shodan_dns" and not hostname.endswith(f".{domain}"):
                        hostname = f"{hostname}.{domain}"
                    if len(hostname) <= 253 and HOSTNAME_PATTERN.fullmatch(hostname):
                        subdomains.add(hostname)

            selected = sorted(subdomains)[:DNS_SUBDOMAIN_LIMIT]
            subdomain_dns = await asyncio.gather(
                *(fetch_dns(http_client, hostname, ("A", "AAAA", "CNAME")) for hostname in selected)
            )
            raw_results.append({
                "source": "google_public_dns",
                "domain": domain,
                "records": apex_dns if isinstance(apex_dns, dict) else {"error": str(apex_dns)},
                "candidate_subdomain_count": len(subdomains),
                "subdomains": dict(zip(selected, subdomain_dns)),
            })

    formatted_results = [
        {"error": str(result)} if isinstance(result, Exception) else result
        for result in raw_results
    ]

    return {
        "target": target,
        "detected_type": entity_type,
        "results": formatted_results,
    }


if __name__ == "__main__":
    transport_mode = os.getenv("MCP_TRANSPORT", "stdio")
    if transport_mode == "http":
        server_port = int(os.getenv("MCP_PORT", "8001"))
        mcp.run(transport="http", host="0.0.0.0", port=server_port)
    else:
        mcp.run()
