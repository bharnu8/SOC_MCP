# Security SOC MCP Server

AI-powered Security Operations Center backend that enables AI agents to perform security operations through MCP (Model Context Protocol).

## 🎯 Overview

This MCP server provides 8+ tools that allow LLMs to act as SOC analysts, performing tasks like:
- Investigating security alerts
- Enriching threat data from multiple sources
- Correlating events across the infrastructure
- Creating incident tickets
- Executing containment actions

**LLM policy:** LLMs are orchestration-only. Core SOC logic is deterministic and safe by design. See DESIGN_DECISIONS.md.

## 🛠️ Features

### Core Tools (9)

1. **query_siem_logs** - Search security events with advanced filters
2. **lookup_threat_intel** - Enrich IPs/domains/hashes with threat intelligence
3. **get_asset_context** - Retrieve asset details from CMDB
4. **search_email_threats** - Query email gateway for suspicious emails
5. **correlate_events** - Build correlation graphs with multi-hop traversal
6. **analyze_attack_pattern** - Map events to MITRE ATT&CK techniques
7. **create_incident_ticket** - Create idempotent SOAR tickets
8. **execute_containment_action** - Execute containment actions with approval
9. **execute_containment_rollback** - Roll back containment actions safely

### Advanced Capabilities

- **Correlation Engine**: Multi-hop graph traversal with BFS
- **Multi-Hop Event Correlation**: Traversable graph with BFS algorithm
- **Circuit Breakers**: Handles partial failures gracefully with tenacity
- **Multi-Tenancy**: Tenant filtering supported when tenant_id is provided
- **Idempotency**: Duplicate calls return same result
- **Approval Tokens**: Cryptographically signed tokens for destructive actions
- **Rollback Support**: Revert containment actions by rollback ID
- **Realistic Mock Data**: 50,000 events with 3 embedded attack scenarios
- **Prometheus Metrics**: Performance monitoring and observability
- **Tests Included**: Pytest coverage for key components (expand as needed)

## 📌 Design Decisions
See DESIGN_DECISIONS.md for rationale on LLM separation, idempotency, and safety.

## 🧰 Setup

### Prerequisites

- Python 3.12+
- PostgreSQL or SQLite
- Redis
- Azure OpenAI API access (optional)

### Quick Start

#### Option 1: One-Command Startup (Recommended for Development)

**Windows (PowerShell):**
```powershell
.\run.ps1              # Starts in stdio mode
.\run.ps1 --http       # Starts in HTTP mode
```

**Linux/macOS:**
```bash
chmod +x run.sh        # Make executable (first time only)
./run.sh               # Starts in stdio mode
./run.sh --http        # Starts in HTTP mode
```

The script automatically:
- Creates virtual environment (`.venv`) if it doesn't exist
- Installs/updates all dependencies from `requirements.txt`
- Sets `PYTHONPATH` correctly
- Starts the MCP server

**Note:** If you get an execution policy error on Windows, run:
```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

#### Option 2: Docker (Recommended for Production)

```bash
# Clone and start all services
docker-compose up -d

# View logs
docker-compose logs -f soc-mcp soc-api

# Stop services
docker-compose down
```

Services will be available at:
- MCP Server: http://localhost:8000
- Health/Metrics: http://localhost:9090
- PostgreSQL: localhost:5432
- Redis: localhost:6379

#### Option 3: Manual Setup

**Windows:**
```cmd
setup.bat
```

**Linux/macOS:**
```bash
chmod +x setup.sh
./setup.sh
```

### Configuration

1. Copy the environment template:
```bash
cp .env.example .env
```

2. Edit `.env` with your configuration:
```bash
# Database (PostgreSQL or SQLite)
DATABASE_URL=postgresql+asyncpg://user:pass@localhost:5432/soc_db
# or for SQLite:
# DATABASE_URL=sqlite+aiosqlite:///./soc_db.sqlite

# Redis
REDIS_URL=redis://localhost:6379/0
ALLOW_REDIS_UNAVAILABLE=true

# Azure OpenAI (optional)
AZURE_OPENAI_ENDPOINT=https://your-resource.openai.azure.com/
AZURE_OPENAI_API_KEY=your-api-key-here

# Security
SECRET_KEY=your-secret-key-min-32-chars
APPROVAL_TOKEN_SECRET=your-approval-secret-min-32-chars

# Mock data (optional)
GENERATE_MOCK_DATA=true
GENERATE_MOCK_DATA_ASYNC=false

# Correlation persistence
PERSIST_CORRELATIONS=true
```

### Running the Server

#### Using Quick Start Scripts (Easiest)

**Windows:**
```powershell
.\run.ps1              # stdio mode (default)
.\run.ps1 --http       # HTTP mode on port 8000
```

**Linux/macOS:**
```bash
./run.sh               # stdio mode (default)
./run.sh --http        # HTTP mode on port 8000
```

**Why you might see no output:**
The MCP server runs in the foreground and waits for tool calls, so it may appear “silent.”
To see output, use one of the options below.

#### Docker

```bash
# Start full stack (PostgreSQL, Redis, MCP Server, API)
docker-compose up -d

# Run only the MCP server (requires external DB/Redis)
docker run -p 8000:8000 \
  -e DATABASE_URL=postgresql+asyncpg://user:pass@host:5432/soc_db \
  -e REDIS_URL=redis://host:6379/0 \
  soc-mcp-server

# Run only the API server (health/metrics)
docker run -p 9090:9090 \
  -e DATABASE_URL=postgresql+asyncpg://user:pass@host:5432/soc_db \
  -e REDIS_URL=redis://host:6379/0 \
  soc-mcp-server python src/api.py
```

#### Manual (with activated venv)

**Stdio Transport:**
```bash
python src/server.py
```

**HTTP Transport:**
```bash
python src/server.py --http
```

**With Health Checks and Metrics (separate terminals):**
```bash
python src/server.py

# Terminal 2: Run HTTP API
python src/api.py
```

Then access:
- Health: http://localhost:9090/health
- Metrics: http://localhost:9090/metrics
- API Info: http://localhost:9090/

### Getting Output from the Server

**Option 1: HTTP mode + browser**
```bash
./run.sh --http
# or on Windows:
.\run.ps1 --http
```
Then open:
- http://localhost:8000 (MCP HTTP transport)
- http://localhost:9090/health (after starting api.py)

**Option 2: Deterministic validation output**
```bash
python scripts/run_mcp_validation.py
```
This writes results to `mcp_validation_output.json`.

## 📊 Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     AI Agent (LLM)                          │
└────────────────────┬────────────────────────────────────────┘
                     │ MCP Protocol
┌────────────────────▼────────────────────────────────────────┐
│              Security SOC MCP Server                        │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  Tools: query_siem | threat_intel | correlate |...  │   │
│  └──────────────────────────────────────────────────────┘   │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  Services: Correlation Engine | Threat Intel | ...  │   │
│  └──────────────────────────────────────────────────────┘   │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  Utils: Circuit Breaker | Cache | Rate Limiter      │   │
│  └──────────────────────────────────────────────────────┘   │
└────────────────┬──────────────────┬──────────────────────────┘
                 │                  │
        ┌────────▼────────┐  ┌──────▼──────┐
        │   PostgreSQL/   │  │    Redis    │
        │     SQLite      │  │   Cache     │
        └─────────────────┘  └─────────────┘
```

## 🎬 Demo (single-flow, end-to-end)

This demo generates mock data, passes it to the LLM, lets the LLM choose MCP tools, executes those tools, and returns a final summary.

```bash
# 1) Run deterministic validation (no LLM)
python scripts/run_mcp_validation.py

# 2) Run LLM-driven flow (uses Azure OpenAI if configured)
python scripts/test_with_llm.py
```

Outputs:
- llm_tool_run_output.json (LLM flow outputs)
- mcp_validation_output.json (deterministic validation)
- logs/soc_mcp.log (full tool/service logs)

## 🧪 Testing

Run the test suite:

```bash
# All tests with coverage
pytest tests/ -v --cov=src --cov-report=html

# Specific test module
pytest tests/test_correlation.py -v

# With detailed output
pytest tests/ -vv -s
```

View coverage report:
```bash
open htmlcov/index.html  # macOS
xdg-open htmlcov/index.html  # Linux
start htmlcov/index.html  # Windows
```

## 🔒 Security

### Approval Tokens

Destructive actions require approval tokens generated with:

```python
from src.utils.helpers import ApprovalTokenManager

token = ApprovalTokenManager.generate_approval_token(
    action="isolate_host",
    target="192.168.1.100",
    requester="admin",
    valid_for_minutes=15
)
```

### Multi-Tenancy

Tenant filtering is supported when tenant_id is provided in tool inputs.

### Rate Limiting

Configurable rate limits:
- Per-minute limits
- Per-hour limits
- Fair distribution across tenants

## 📈 Performance

### Correlation Engine Benchmarks

Benchmarks are environment-dependent. Run your own measurements before relying on these numbers in production.

### Circuit Breaker Settings

- Failure threshold: 5 consecutive failures
- Recovery timeout: 60 seconds
- Automatic fallback to cached data

## 🔧 Development

### Project Structure

```
security_soc_mcp/
├── src/
│   ├── server.py              # Main MCP server
│   ├── api.py                 # HTTP endpoints
│   ├── config.py              # Configuration
│   ├── models/                # Pydantic models
│   ├── database/              # SQLAlchemy models
│   ├── services/              # Business logic
│   │   ├── correlation.py     # Correlation engine
│   │   ├── threat_intel.py    # Threat intelligence
│   │   └── mock_data.py       # Data generation
│   └── utils/                 # Utilities
│       ├── logging.py         # Structured logging
│       ├── redis_client.py    # Redis cache/sessions
│       └── helpers.py         # Circuit breaker, etc.
├── tests/                     # Test suite
├── scripts/                   # Utility scripts
├── run.sh                     # Quick start script (Linux/macOS)
├── run.ps1                    # Quick start script (Windows)
├── Dockerfile                 # Container build
├── docker-compose.yml         # Full stack deployment
├── .dockerignore              # Docker build exclusions
├── requirements.txt           # Python dependencies
├── setup.bat                  # Windows setup
├── setup.sh                   # Linux/macOS setup
├── examples/                  # (Optional) Local examples
├── .env.example               # Configuration template
└── README.md                  # This file
```

### Adding New Tools

1. Define Pydantic input model in `src/models/`
2. Implement tool function with `@mcp.tool()` decorator
3. Add annotations (readOnlyHint, destructiveHint, etc.)
4. Write tests in `tests/`
5. Update documentation

## 🤝 Integration with Azure OpenAI

Configure in `.env`:
```bash
AZURE_OPENAI_ENDPOINT=https://your-resource.openai.azure.com/
AZURE_OPENAI_API_KEY=your-api-key
AZURE_OPENAI_DEPLOYMENT_NAME=gpt-4
```

Use in your agent code (example only):
```python
from openai import AzureOpenAI

client = AzureOpenAI(
    azure_endpoint=os.getenv("AZURE_OPENAI_ENDPOINT"),
    api_key=os.getenv("AZURE_OPENAI_API_KEY"),
    api_version="2024-02-15-preview"
)

# Agent uses MCP tools via the server
```

## 📝 Examples

### Query Security Events

```python
# Find high-severity events in last 24 hours
result = await query_siem_logs({
    "start_time": "2024-01-15T00:00:00",
    "severity": ["high", "critical"],
    "limit": 100
})
```

### Correlate Events

```python
# Build correlation graph from seed event
result = await correlate_events({
    "seed_event_id": "evt-12345",
    "correlation_criteria": ["ip", "user", "temporal"],
    "time_window_minutes": 60,
    "max_hops": 3
})
```

### Execute Containment

```python
# Generate approval token
token = ApprovalTokenManager.generate_approval_token(
    action="block_ip",
    target="203.0.113.42",
    requester="soc_analyst"
)

# Execute action
result = await execute_containment_action({
    "action": "block_ip",
    "target": "203.0.113.42",
    "reason": "Confirmed C2 communication",
    "approval_token": token
})
```

## 📊 Monitoring

### Prometheus Metrics

Available at `http://localhost:9090/metrics`:

- `soc_mcp_requests_total` - Total requests by tool and status
- `soc_mcp_request_duration_seconds` - Request duration histogram
- `soc_mcp_active_sessions` - Active session count
- `soc_mcp_events_total` - Total events in database

### Health Checks

- `/health` - Basic health check
- `/ready` - Readiness check (database connectivity)

## 🐛 Troubleshooting

### Docker Issues

```bash
# Rebuild containers after code changes
docker-compose build --no-cache

# View container logs
docker-compose logs -f soc-mcp soc-api

# Access container shell
docker-compose exec soc-mcp bash

# Reset all data (volumes)
docker-compose down -v
```

### Database Connection Issues

```bash
# Check connection string
echo $DATABASE_URL

# Test connection
python -c "from src.database.connection import init_db; import asyncio; asyncio.run(init_db())"
```

### Redis Connection Issues

```bash
# Test Redis
redis-cli ping

# Check configuration
echo $REDIS_URL
```

### Import Errors

```bash
# Reinstall dependencies
pip install -r requirements.txt --force-reinstall
```

## 📜 License

MIT License - See LICENSE file for details

## 🙏 Acknowledgments

- MCP Protocol by Anthropic
- FastMCP Python SDK
- SQLAlchemy, Redis, FastAPI communities

---

**Built with ❤️ for AI-powered Security Operations**