# Design Decisions

## 1. LLMs are orchestration only
LLMs are never part of core SOC logic. They only call MCP tools. Deterministic logic, validation, and safety checks live in the backend.

## 2. Deterministic core logic
Event correlation, threat enrichment, and containment execution are implemented with explicit rules and typed inputs. This enables repeatable tests and safe retries.

## 3. Idempotency by design
Operations that create state (incident tickets, containment actions) use hash-based idempotency to ensure the same input yields the same output without duplicates.

## 4. Safety-first actions
Destructive actions require approval tokens. Containment actions are logged and reversible with rollback IDs.

## 5. Multi-tenancy
All tool inputs accept `tenant_id`. When multi-tenancy is enabled, `tenant_id` is required. Optional `session_id` validation enforces tenant isolation if sessions are used.

## 6. Testing & verification
Tests validate key components (e.g., correlation) and scripts provide deterministic, JSON output for manual verification.

## 7. Trade-off: Graph vs Relational
We model relationships in a relational database and perform correlation in memory rather than using a graph database.

**Why relational**
- Simpler operational footprint and fewer dependencies
- Easier local setup and testing
- SQL queries for filters and pagination are straightforward

**What we lose vs graph DB**
- Native graph traversals and advanced graph analytics
- Potential performance gains for large, dense graphs

**Mitigation**
- Use in-memory BFS for correlation within bounded windows
- Keep correlation depth/time windows small and explicit

## 8. Trade-off: Redis vs In-memory Cache
Redis is used for sessions, rate limiting, and cache layers instead of in-process memory.

**Why Redis**
- Works across multiple processes and hosts
- Durable enough for short-lived state
- Production-ready rate limiting and session storage

**What we lose vs in-memory**
- Added dependency and operational overhead
- Slightly higher latency than in-process memory

**Mitigation**
- Keep keys scoped and short-lived
- Allow feature flags to disable Redis if needed in dev

## 9. Containerization Strategy
The application is containerized using Docker with a multi-stage build.

**Why Docker**
- Consistent environment across dev, staging, and production
- Easy horizontal scaling with orchestrators (Kubernetes, ECS)
- Simplified dependency management
- Isolated security context (non-root user)

**Design choices**
- Multi-stage build reduces final image size (~200MB vs ~800MB)
- Non-root user (`socmcp`) for security best practices
- Health checks enable orchestrator-managed restarts
- docker-compose for local full-stack development

**Production considerations**
- Use external secrets management (Vault, AWS Secrets Manager)
- Configure resource limits in orchestrator
- Enable log aggregation (ELK, CloudWatch)
- Use managed PostgreSQL/Redis in cloud environments


**Workflow**

┌─────────────────────────────────────────────────────────┐
│ 1. Data Generation (on startup)                        │
│    - 50k security events with embedded attack patterns │
│    - 500 assets with criticality/zones                 │
│    - 1000 email threats                                 │
└────────────────┬────────────────────────────────────────┘
                 │
┌────────────────▼────────────────────────────────────────┐
│ 2. LLM Receives Alert/Investigation Request            │
│    - User/System provides seed event or alert          │
│    - LLM decides which MCP tools to invoke             │
└────────────────┬────────────────────────────────────────┘
                 │
┌────────────────▼────────────────────────────────────────┐
│ 3. Investigation Phase (LLM calls multiple tools)      │
│                                                         │
│    query_siem_logs ────────────> Find related events   │
│         │                         by filters/time      │
│         │                                               │
│         ├─> correlate_events ───> Build graph: find    │
│         │                         events with same     │
│         │                         IP/user/hostname     │
│         │                         (BFS, max 3 hops)    │
│         │                                               │
│         ├─> lookup_threat_intel > Enrich IPs/domains   │
│         │                         via external APIs    │
│         │                         (VirusTotal, etc)    │
│         │                                               │
│         ├─> get_asset_context ──> Get asset details    │
│         │                         (owner, criticality) │
│         │                                               │
│         └─> search_email_threats > Check phishing      │
│                                    campaigns            │
└────────────────┬────────────────────────────────────────┘
                 │
┌────────────────▼────────────────────────────────────────┐
│ 4. Analysis Phase                                       │
│                                                         │
│    analyze_attack_pattern ───> Map events to MITRE     │
│                                ATT&CK techniques        │
│                                (T1566 Phishing, etc)    │
└────────────────┬────────────────────────────────────────┘
                 │
┌────────────────▼────────────────────────────────────────┐
│ 5. Response Phase                                       │
│                                                         │
│    create_incident_ticket ──> Create SOAR ticket       │
│         │                      (idempotent - hash-based)│
│         │                                               │
│         ├─> execute_containment_action ──> Block IP,   │
│         │                                  isolate host │
│         │                                  (requires    │
│         │                                  approval     │
│         │                                  token)       │
│         └─> execute_containment_rollback ─> Revert     │
│                                            action by   │
│                                            rollback ID │
└────────────────┬────────────────────────────────────────┘
                 │
┌────────────────▼────────────────────────────────────────┐
│ 6. LLM Synthesizes Final Report                        │
│    - Summarizes findings from all tool outputs         │
│    - Provides recommendations                           │
│    - Returns to analyst                                 │
└─────────────────────────────────────────────────────────┘
