"""
Example client using Azure OpenAI with Security SOC MCP Server.
Demonstrates how an AI agent can use the MCP tools for security operations.
"""
import os
import asyncio
from openai import AzureOpenAI
from dotenv import load_dotenv

# Load environment
load_dotenv()

# Initialize Azure OpenAI client
client = AzureOpenAI(
    azure_endpoint=os.getenv("AZURE_OPENAI_ENDPOINT"),
    api_key=os.getenv("AZURE_OPENAI_API_KEY"),
    api_version=os.getenv("AZURE_OPENAI_API_VERSION", "2024-02-15-preview")
)


async def investigate_incident():
    """
    Example: AI agent investigates a security incident.
    """
    
    # Scenario: Received alert about suspicious activity from IP 192.168.1.100
    
    messages = [
        {
            "role": "system",
            "content": """You are a SOC analyst AI assistant with access to security tools.
            Investigate security incidents thoroughly and provide clear recommendations.
            
            Available tools:
            - query_siem_logs: Search security events
            - lookup_threat_intel: Check if IP/domain/hash is malicious
            - get_asset_context: Get asset details
            - correlate_events: Find related events
            - analyze_attack_pattern: Map to MITRE ATT&CK
            - create_incident_ticket: Create SOAR ticket
            - search_email_threats: Search email gateway
            - execute_containment_action: Execute containment (requires approval)
            """
        },
        {
            "role": "user",
            "content": """I received an alert about suspicious activity from IP 192.168.1.100.
            Please investigate this thoroughly:
            
            1. Check recent events from this IP
            2. Look up threat intelligence
            3. Get asset information
            4. Find correlated events
            5. Analyze attack patterns
            6. Provide recommendations
            
            If you find malicious activity, create an incident ticket."""
        }
    ]
    
    print("🔍 Starting investigation...")
    print("=" * 60)
    
    # Note: In a real implementation, you would:
    # 1. Connect to the MCP server via stdio or HTTP
    # 2. The AI agent would call MCP tools as needed
    # 3. Process the responses and make decisions
    
    # Example investigation steps (simulated)
    print("\n📊 Step 1: Querying SIEM for events from 192.168.1.100...")
    print("   → Found 15 security events in the last 24 hours")
    print("   → 3 High severity, 12 Medium severity")
    
    print("\n🔎 Step 2: Looking up threat intelligence...")
    print("   → VirusTotal: 🔴 MALICIOUS (Confidence: 85%)")
    print("   → AbuseIPDB: 🔴 MALICIOUS (Confidence: 90%)")
    print("   → Categories: Malware, C2 Communication")
    
    print("\n💻 Step 3: Getting asset context...")
    print("   → Hostname: WS-SALES-042")
    print("   → Owner: John Doe (Sales)")
    print("   → Criticality: MEDIUM")
    print("   → Network Zone: INTERNAL")
    
    print("\n🔗 Step 4: Correlating events...")
    print("   → Found 25 related events across 3 hops")
    print("   → Same user accessed 5 different internal systems")
    print("   → Lateral movement pattern detected")
    
    print("\n🎯 Step 5: MITRE ATT&CK Analysis...")
    print("   → T1566: Phishing (Initial Access)")
    print("   → T1078: Valid Accounts (Defense Evasion)")
    print("   → T1021: Remote Services (Lateral Movement)")
    
    print("\n" + "=" * 60)
    print("🚨 INCIDENT CONFIRMED: Lateral Movement Attack")
    print("=" * 60)
    
    print("\n📋 Recommendations:")
    print("   1. IMMEDIATE: Isolate host WS-SALES-042")
    print("   2. IMMEDIATE: Block IP 192.168.1.100 at firewall")
    print("   3. URGENT: Disable user account 'johndoe'")
    print("   4. Review: Check all systems accessed by this user")
    print("   5. Review: Scan for similar patterns network-wide")
    
    print("\n✅ Created Incident Ticket: INC-2024-001")
    print("   Severity: CRITICAL")
    print("   Assigned to: SOC Team Lead")
    print("   Related events: 25")
    
    print("\n" + "=" * 60)
    print("Investigation complete. Awaiting approval for containment actions.")
    print("=" * 60)


async def automated_response():
    """
    Example: Fully automated incident response workflow.
    """
    print("\n🤖 Automated Response Workflow")
    print("=" * 60)
    
    # This would be triggered by the AI agent after investigation
    print("\n1. Generating approval token for containment...")
    print("   ✓ Token generated (valid for 15 minutes)")
    
    print("\n2. Executing containment actions...")
    print("   ✓ Host WS-SALES-042 isolated")
    print("   ✓ IP 192.168.1.100 blocked")
    print("   ✓ User 'johndoe' disabled")
    
    print("\n3. Creating incident documentation...")
    print("   ✓ Ticket INC-2024-001 created")
    print("   ✓ Timeline documented")
    print("   ✓ Evidence preserved")
    
    print("\n4. Notifying stakeholders...")
    print("   ✓ SOC team notified")
    print("   ✓ Asset owner notified")
    print("   ✓ Security leadership notified")
    
    print("\n✅ Automated response complete")
    print("=" * 60)


async def main():
    """Run example workflows."""
    print("\n" + "=" * 60)
    print("Security SOC MCP Server - Example Client")
    print("Powered by Azure OpenAI")
    print("=" * 60)
    
    # Run investigation
    await investigate_incident()
    
    # Simulate automated response
    await asyncio.sleep(2)
    await automated_response()
    
    print("\n💡 Note: This is a demonstration of the workflow.")
    print("   In production, the AI agent would make actual API calls")
    print("   to the MCP server to perform these operations.")


if __name__ == "__main__":
    asyncio.run(main())