# cloud-integration-guardrails

[![tests](https://github.com/shankarajan/cloud-integration-guardrails/actions/workflows/tests.yml/badge.svg)](https://github.com/shankarajan/cloud-integration-guardrails/actions/workflows/tests.yml)

Each cloud secures itself well. The connections **between** them are where owners, keys and logs go missing. This project lists every integration in one file, checks it, and shows which control to use on AWS, Azure, Azure Copilot, Google Cloud and VMware Cloud Foundation (VCF).

**Jump to:** [Start](#start) · [Architecture](#architecture) · [What it checks](#what-it-checks) · [Service map](#service-map) · [AI connections](#controls-for-ai-connections) · [Inventory](#inventory-reference) · [Rollout](#rollout) · [Limits](#assumptions-and-limits)

## Start

Requires Python 3.11 or later and has no dependencies.

```bash
git clone https://github.com/shankarajan/cloud-integration-guardrails.git
cd cloud-integration-guardrails
python -m integration_check examples/inventory.json --today 2026-12-01
```

```text
Integrations: 4  Findings: 9
  high   aws-agent-to-bigquery: secret is 275 days old, limit is 90
  high   aws-agent-to-bigquery: reaches restricted data over a public endpoint
  high   aws-agent-to-bigquery: no tool allow list, so new tools are available to the agent automatically
  high   chat-to-servicenow: no owner
  high   chat-to-servicenow: reaches confidential data over a public endpoint
  high   chat-to-servicenow: calls are not logged
  high   vcf-alerts-to-servicenow, chat-to-servicenow: share the credential snow-app
  medium chat-to-servicenow: last reviewed on 2026-02-01
  medium vcf-alerts-to-servicenow: failed events are lost, because there is no dead-letter queue
```

## Architecture

![Map from the systems that connect, through gateways and checks, to the data and systems they protect](docs/architecture.svg)

Open and edit in draw.io: [architecture](https://app.diagrams.net/#Uhttps%3A%2F%2Fraw.githubusercontent.com%2Fshankarajan%2Fcloud-integration-guardrails%2Fmain%2Fdocs%2Farchitecture.drawio) · [workflow](https://app.diagrams.net/#Uhttps%3A%2F%2Fraw.githubusercontent.com%2Fshankarajan%2Fcloud-integration-guardrails%2Fmain%2Fdocs%2Fworkflow.drawio)

![Approving a new integration, as a flowchart](docs/workflow.svg)

## What it checks

| Finding | Better choice |
|---|---|
| No authentication | Any identity at all, then a federated one |
| Stored key too old, or never rotated | Workload identity federation or a managed identity, so there is no key to steal |
| Shared credential | One per integration. Otherwise you cannot switch off one without breaking the others |
| Admin access | The smallest role that works |
| Sensitive data over a public endpoint | A private endpoint, or a gateway with strict rules |
| Calls not logged | Log who called, what and when |
| Agent with no tool allow list | Name each tool it may use |
| Agent that can change things without approval | A person approves changes |
| No dead-letter queue | Keep failed events, so none disappear silently |
| No owner, or no recent review | A named team, twice a year |

| Exit code | Meaning |
|---|---|
| 0 | Nothing at or above `--fail-on` |
| 1 | Findings |
| 2 | The inventory could not be used |

## Service map

Similar jobs, different names. Services in one row are close, not identical.

| Job | AWS | Azure | Google Cloud | VCF |
|---|---|---|---|---|
| Publish and protect APIs | API Gateway | API Management | Apigee, API Gateway | Avi Load Balancer |
| Route events | EventBridge | Event Grid | Eventarc | Alert notifications in VCF Operations |
| Queues and messages | SQS, SNS | Service Bus | Pub/Sub | Your own broker |
| Workflows | Step Functions | Logic Apps | Workflows, Application Integration | VCF Operations orchestrator |
| Sign in without keys | IAM roles, OIDC federation | Managed identities, workload identity federation | Workload Identity Federation | Service accounts in your identity provider |
| Private connection | PrivateLink | Private Link | Private Service Connect | NSX |
| Secrets | Secrets Manager | Key Vault | Secret Manager | An external vault |
| Gateway for agent tools | AgentCore Gateway | API Management | Apigee, Agent Gateway | Your own gateway |

## Controls for AI connections

Every platform can now expose its services to AI agents through the Model Context Protocol (MCP). These are the vendor controls to switch on first.

| Platform | Use | Source |
|---|---|---|
| **Azure Copilot** | It works with the signed-in user's permissions, and is available to the whole tenant by default. Limit it to chosen groups, and tighten Azure RBAC before you widen access | [Manage access](https://learn.microsoft.com/en-us/azure/copilot/manage-access) |
| **Azure** | Put MCP servers behind API Management and validate Microsoft Entra tokens | [Secure MCP servers](https://learn.microsoft.com/en-us/azure/api-management/secure-mcp-servers) |
| **AWS** | Put MCP servers behind AgentCore Gateway, and use Policy to decide each tool call | [Enterprise MCP gateway](https://aws.amazon.com/blogs/alps/build-an-enterprise-mcp-gateway-with-amazon-bedrock-agentcore/) |
| **Google Cloud** | Control access with IAM, block tools that write, and scan calls with Model Armor | [MCP access control](https://docs.cloud.google.com/mcp/access-control) and [blocking write tools](https://docs.cloud.google.com/mcp/prevent-read-write-tool-use) |
| **VCF** | Start read-only. Give the agent its own vCenter role, limited to named folders or clusters | [Security guidelines](https://github.com/vmware/vcf-security-and-compliance-guidelines) |
| **Any** | Never pass a user's token on to another service | [MCP security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices) |

**Watch out:** AWS notes that rate limits on its gateway let traffic through if they fail, so they are not a security control.

## Inventory reference

Copy [`examples/inventory.json`](examples/inventory.json). Never put a secret in it, only its name.

| Field | Values |
|---|---|
| `systems.<name>.platform` | Free text |
| `systems.<name>.data` | `public`, `internal`, `confidential` or `restricted` |
| `kind` | `mcp`, `api`, `event`, `connector` or `pipeline` |
| `from`, `to` | System names. `from` makes the call and holds the credential |
| `auth` | `federated`, `managed-identity`, `mtls`, `oauth-user`, `oauth-app`, `secret`, `api-key` or `none` |
| `credential`, `rotated` | Its name, and the date it was last changed |
| `access` | `read`, `write` or `admin` |
| `tools`, `approval` | For `mcp`: allowed tools, and who approves changes |
| `dead_letter` | For `event`: where failed events go |
| `public`, `logged` | `true` or `false` |
| `owner`, `reviewed` | A team, and a date |

The same file works with [integration-breach-response](https://github.com/shankarajan/integration-breach-response), which shows what a stolen credential could reach.

## Rollout

1. **List** the integrations that touch your most sensitive system. Ten is a good start.
2. **Check** with `--fail-on high`, and fix only those findings.
3. **Move** stored keys to federation, beginning with cross-cloud ones.
4. **Require** an inventory entry in every pull request that adds an integration.
5. **Review** twice a year, and remove what nobody claims.

Where to look: enterprise applications and consent grants in Microsoft Entra, IAM roles that trust outside accounts, Google service account keys, vCenter service accounts, SaaS connected apps, webhooks and scheduled jobs.

## Assumptions and limits

- It checks what you write down. It does not discover integrations or connect to any cloud.
- The limits of 90 and 180 days are examples. Use your own policy.
- Product names and features change often. The map was written in December 2026, so confirm details with the vendor.
- "VCF" means VMware Cloud Foundation.

## File tree

```text
cloud-integration-guardrails/
├── integration_check/
│   ├── check.py        the rules
│   └── __main__.py     the command line
├── examples/inventory.json   fictional systems and integrations
├── tests/test_integrations.py
├── docs/               diagrams, as images and editable draw.io files
└── LICENSE
```

Run the tests with `python -m pip install pytest` and `python -m pytest`.

## Related projects

- [integration-breach-response](https://github.com/shankarajan/integration-breach-response): when one of these is breached
- [agent-identity-register](https://github.com/shankarajan/agent-identity-register): the agents behind the connections
- [aws-security-guardrails](https://github.com/shankarajan/aws-security-guardrails) and [azure-policy-guardrails](https://github.com/shankarajan/azure-policy-guardrails): rules inside each cloud

## Questions and contributions

Issues and pull requests are welcome. Please leave out real system names, credentials and anything confidential. If this helped you, a star helps others find it.

## License and trademarks

[MIT](LICENSE). This is an independent project, not affiliated with or endorsed by any vendor named here. Diagrams were made with draw.io. Product names and icons belong to their owners.
