"""
LLM-driven MCP tool test harness.
Uses Azure OpenAI as the client to decide which MCP tools to call.
Stores all tool calls and outputs in JSON.
"""
import asyncio
import json
import os
from pathlib import Path
from datetime import datetime
from typing import Any, Dict, List

from openai import AzureOpenAI
from dotenv import load_dotenv

from src.config import settings
from src.database.connection import init_db, get_db_session, close_db
from src.services.mock_data import generate_mock_data
from src.database.models import SecurityEventDB, AssetDB, EmailThreatDB
from src.utils.helpers import ApprovalTokenManager
from src.models import (
    QuerySIEMLogsInput,
    ThreatIntelligenceInput,
    AssetContextInput,
    SearchEmailThreatsInput,
    CorrelateEventsInput,
    AnalyzeAttackPatternInput,
    CreateIncidentTicketInput,
    ExecuteContainmentActionInput,
    ExecuteContainmentRollbackInput,
    ResponseFormat,
    SeverityLevel,
    ContainmentAction,
)
from src.server import (
    query_siem_logs,
    lookup_threat_intel,
    get_asset_context,
    search_email_threats,
    correlate_events,
    analyze_attack_pattern,
    create_incident_ticket,
    execute_containment_action,
    execute_containment_rollback,
)

OUTPUT_PATH = r"c:\SOC_PROJ\SOC_MCP\llm_tool_run_output.json"

TOOL_SCHEMAS: List[Dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "query_siem_logs",
            "description": "Search SIEM security events with filters",
            "parameters": QuerySIEMLogsInput.model_json_schema()
        }
    },
    {
        "type": "function",
        "function": {
            "name": "lookup_threat_intel",
            "description": "Lookup threat intelligence for an indicator",
            "parameters": ThreatIntelligenceInput.model_json_schema()
        }
    },
    {
        "type": "function",
        "function": {
            "name": "get_asset_context",
            "description": "Get asset details by IP or hostname",
            "parameters": AssetContextInput.model_json_schema()
        }
    },
    {
        "type": "function",
        "function": {
            "name": "search_email_threats",
            "description": "Search email threats with filters",
            "parameters": SearchEmailThreatsInput.model_json_schema()
        }
    },
    {
        "type": "function",
        "function": {
            "name": "correlate_events",
            "description": "Build correlation graph for a seed event",
            "parameters": CorrelateEventsInput.model_json_schema()
        }
    },
    {
        "type": "function",
        "function": {
            "name": "analyze_attack_pattern",
            "description": "Map events to MITRE ATT&CK techniques",
            "parameters": AnalyzeAttackPatternInput.model_json_schema()
        }
    },
    {
        "type": "function",
        "function": {
            "name": "create_incident_ticket",
            "description": "Create an incident ticket (idempotent)",
            "parameters": CreateIncidentTicketInput.model_json_schema()
        }
    },
    {
        "type": "function",
        "function": {
            "name": "execute_containment_action",
            "description": "Execute containment action with approval token",
            "parameters": ExecuteContainmentActionInput.model_json_schema()
        }
    },
    {
        "type": "function",
        "function": {
            "name": "execute_containment_rollback",
            "description": "Rollback a containment action",
            "parameters": ExecuteContainmentRollbackInput.model_json_schema()
        }
    }
]

TOOL_HANDLERS = {
    "query_siem_logs": (QuerySIEMLogsInput, query_siem_logs),
    "lookup_threat_intel": (ThreatIntelligenceInput, lookup_threat_intel),
    "get_asset_context": (AssetContextInput, get_asset_context),
    "search_email_threats": (SearchEmailThreatsInput, search_email_threats),
    "correlate_events": (CorrelateEventsInput, correlate_events),
    "analyze_attack_pattern": (AnalyzeAttackPatternInput, analyze_attack_pattern),
    "create_incident_ticket": (CreateIncidentTicketInput, create_incident_ticket),
    "execute_containment_action": (ExecuteContainmentActionInput, execute_containment_action),
    "execute_containment_rollback": (ExecuteContainmentRollbackInput, execute_containment_rollback),
}


def build_client() -> AzureOpenAI:
    project_root = Path(__file__).resolve().parents[1]
    load_dotenv(dotenv_path=project_root / ".env")

    endpoint = (os.getenv("AZURE_OPENAI_ENDPOINT") or settings.azure_openai_endpoint or "").strip().strip("\"").strip("'")
    api_key = (os.getenv("AZURE_OPENAI_API_KEY") or settings.azure_openai_api_key or "").strip().strip("\"").strip("'")
    api_version = (os.getenv("AZURE_OPENAI_API_VERSION") or settings.azure_openai_api_version or "").strip().strip("\"").strip("'")
    deployment = (os.getenv("AZURE_OPENAI_DEPLOYMENT_NAME") or settings.azure_openai_deployment_name or "").strip().strip("\"").strip("'")

    if not endpoint or not endpoint.startswith("http"):
        raise ValueError("AZURE_OPENAI_ENDPOINT must include http/https")
    if not api_key:
        raise ValueError("AZURE_OPENAI_API_KEY is missing")

    return AzureOpenAI(
        azure_endpoint=endpoint,
        api_key=api_key,
        api_version=api_version,
    ), deployment


async def prepare_dummy_data() -> Dict[str, Any]:
    await init_db()
    events, assets, emails = await generate_mock_data(event_count=200, num_attack_scenarios=1)

    async with get_db_session() as db:
        for event in events:
            db.add(SecurityEventDB(
                event_id=event.event_id,
                timestamp=event.timestamp,
                severity=event.severity.value,
                event_type=event.event_type.value,
                source_ip=event.source_ip,
                destination_ip=event.destination_ip,
                user=event.user,
                hostname=event.hostname,
                description=event.description,
                raw_log=event.raw_log,
                metadata_json=event.metadata,
                tenant_id="default",
                correlation_id=event.correlation_id
            ))

        for asset in assets[:50]:
            db.add(AssetDB(
                asset_id=asset.asset_id,
                ip_address=asset.ip_address,
                hostname=asset.hostname,
                owner=asset.owner,
                department=asset.department,
                criticality=asset.criticality.value,
                network_zone=asset.network_zone.value,
                operating_system=asset.operating_system,
                installed_software=asset.installed_software,
                last_scanned=asset.last_scanned,
                vulnerabilities=asset.vulnerabilities,
                tenant_id="default"
            ))

        for email in emails[:100]:
            db.add(EmailThreatDB(
                email_id=email.email_id,
                timestamp=email.timestamp,
                sender=email.sender,
                recipient=email.recipient,
                subject=email.subject,
                threat_score=email.threat_score,
                threats_detected=email.threats_detected,
                attachments=email.attachments,
                urls=email.urls,
                tenant_id="default"
            ))

    seed_event_id = events[0].event_id
    asset_identifier = assets[0].ip_address or assets[0].hostname
    email_sender = emails[0].sender

    return {
        "seed_event_id": seed_event_id,
        "asset_identifier": asset_identifier,
        "email_sender": email_sender
    }


async def execute_tool_call(name: str, arguments: Dict[str, Any]) -> str:
    model_cls, handler = TOOL_HANDLERS[name]
    parsed = model_cls.model_validate(arguments)
    return await handler(parsed)


async def main() -> None:
    context = await prepare_dummy_data()

    try:
        client, deployment = build_client()
    except Exception as e:
        output = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "error": str(e),
            "hint": "Set AZURE_OPENAI_ENDPOINT and AZURE_OPENAI_API_KEY in .env",
        }
        with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2)
        await close_db()
        return

    system_prompt = (
        "You are a SOC analyst agent. Use tools to investigate the request. "
        "Call tools with valid JSON arguments. Do not invent outputs."
    )

    user_prompt = (
        "Investigate suspicious activity for a seed event. "
        f"Seed event ID: {context['seed_event_id']}. "
        f"Also check asset {context['asset_identifier']} and emails from {context['email_sender']}. "
        "Use query_siem_logs, correlate_events, lookup_threat_intel, get_asset_context, "
        "search_email_threats, analyze_attack_pattern, create_incident_ticket, and execute_containment_action."
    )

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]

    tool_log: List[Dict[str, Any]] = []

    # Step 1: Ask model to call tools
    try:
        response = client.chat.completions.create(
            model=deployment,
            messages=messages,
            tools=TOOL_SCHEMAS,
            tool_choice="auto",
        )
    except Exception as e:
        output = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "error": str(e),
            "hint": "Verify AZURE_OPENAI_DEPLOYMENT_NAME and endpoint in .env",
        }
        with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2)
        await close_db()
        return

    final_content = None
    max_rounds = 6

    for step in range(1, max_rounds + 1):
        assistant_message = response.choices[0].message
        tool_calls = assistant_message.tool_calls or []

        if tool_calls:
            messages.append(assistant_message)

        # Execute tool calls
        if tool_calls:
            for call in tool_calls:
                name = call.function.name
                try:
                    args = json.loads(call.function.arguments or "{}")
                except json.JSONDecodeError as e:
                    result = f"Invalid tool arguments JSON: {str(e)}"
                    tool_log.append({
                        "step": step,
                        "tool": name,
                        "arguments": call.function.arguments or "{}",
                        "result": result
                    })
                    messages.append({
                        "role": "tool",
                        "tool_call_id": call.id,
                        "name": name,
                        "content": result,
                    })
                    continue

                # Inject defaults where needed
                if name == "execute_containment_action":
                    args["approval_token"] = ApprovalTokenManager.generate_approval_token(
                        action=ContainmentAction.BLOCK_IP.value,
                        target=args.get("target", "203.0.113.42"),
                        requester="soc_analyst",
                        valid_for_minutes=15
                    )
                    args.setdefault("reason", "Validation containment action")
                    args.setdefault("action", ContainmentAction.BLOCK_IP.value)
                    args.setdefault("target", "203.0.113.42")
                    args.setdefault("response_format", ResponseFormat.JSON.value)
                if name == "execute_containment_rollback":
                    args["approval_token"] = ApprovalTokenManager.generate_approval_token(
                        action="rollback",
                        target=args.get("rollback_id", "rollback-id"),
                        requester="soc_analyst",
                        valid_for_minutes=15
                    )
                    args.setdefault("reason", "Validation rollback")
                    args.setdefault("response_format", ResponseFormat.JSON.value)

                if "response_format" in args and args["response_format"] == "markdown":
                    args["response_format"] = ResponseFormat.JSON.value
                elif "response_format" not in args:
                    args["response_format"] = ResponseFormat.JSON.value

                if "tenant_id" in QuerySIEMLogsInput.model_fields and name in {
                    "query_siem_logs", "get_asset_context", "search_email_threats",
                    "correlate_events", "analyze_attack_pattern",
                    "create_incident_ticket", "execute_containment_action"
                }:
                    args.setdefault("tenant_id", "default")

                result = await execute_tool_call(name, args)

                tool_log.append({
                    "step": step,
                    "tool": name,
                    "arguments": args,
                    "result": result
                })

                messages.append({
                    "role": "tool",
                    "tool_call_id": call.id,
                    "name": name,
                    "content": result,
                })

            # Continue the loop with tool outputs added
            try:
                response = client.chat.completions.create(
                    model=deployment,
                    messages=messages,
                    tools=TOOL_SCHEMAS,
                    tool_choice="auto",
                )
            except Exception as e:
                final_content = f"LLM follow-up failed: {str(e)}"
                break
        else:
            final_content = assistant_message.content
            break

    if final_content is None:
        try:
            final_response = client.chat.completions.create(
                model=deployment,
                messages=messages,
            )
            final_content = final_response.choices[0].message.content
        except Exception as e:
            final_content = f"LLM final response failed: {str(e)}"

    output = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "seed_event_id": context["seed_event_id"],
        "asset_identifier": context["asset_identifier"],
        "email_sender": context["email_sender"],
        "tool_calls": tool_log,
        "final_response": final_content,
    }

    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2)

    await close_db()


if __name__ == "__main__":
    asyncio.run(main())
