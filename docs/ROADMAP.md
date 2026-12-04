# CyberShield: System Description and Development Roadmap

*Version 1.0, December 2026. An AI-powered intrusion detection and prevention platform for websites, servers, networks and cloud environments.*

## 1. Executive Summary

CyberShield is a unified security platform that combines an Intrusion Detection System (IDS), an Intrusion Prevention System (IPS), Machine Learning (ML) and Artificial Intelligence (AI) in a single product. It connects to websites, applications, servers, networks and cloud accounts, watches what happens on them, decides whether activity is malicious, explains its findings in plain language, and responds in proportion to the risk.

Most IDS/IPS projects follow one pattern: train a classifier, show alerts on a dashboard. CyberShield is deliberately different. Its identity is captured in one sentence:

> **CyberShield detects threats, explains them in plain language, responds in proportion to the risk, and learns from administrator feedback.**

The platform is built around one architectural idea: **every integration is a plug-in around a common core.** Each source of data (an API, a reverse proxy, a network sensor, a server agent, a cloud account) is an *input adapter* that converts what it sees into one standard event format. Each way of stopping an attack (a proxy block, a firewall rule, an agent command, a cloud API call) is an *output adapter* that implements one standard action interface. The core never needs to know where an event came from or how an action will be carried out. Building the five integrations therefore means writing five adapters, not five separate systems.

This document describes the complete system: the vision, scope, architecture, every module, every integration, the ML and AI approach, the technology stack, the safety model, the testing strategy, and a phase-by-phase development plan from the first day of learning to a hardened, multi-customer platform.

## 2. Vision, Goals and Differentiators

### 2.1 Problem statement

Organisations, especially small and medium businesses, face constant attacks such as password guessing, SQL injection, denial of service, port scanning and malware communication. Traditional rule-based IDS/IPS tools detect only attacks they already know about, produce alerts that need an expert to interpret, and tend to either block too aggressively (hurting legitimate users) or not at all. Enterprise tools that solve these problems are expensive and complex.

### 2.2 Goals

- Detect both known attacks and unusual, previously unseen behaviour.
- Connect to many kinds of systems through standard, well-documented integration methods.
- Explain every alert in language a non-expert can act on.
- Respond proportionally instead of using a crude block-or-allow switch.
- Improve over time using feedback from administrators.
- Give each customer a safe, isolated, easy-to-use environment.
- Make unsafe automation hard: simulation mode, allowlists, expiring blocks and a kill switch are built in from the start.

### 2.3 Differentiators

| Differentiator | What it means | Why it matters |
| --- | --- | --- |
| Plain-language AI explanations | An LLM turns a technical alert into a short summary and a recommended next step | Useful to businesses with no security team |
| Graduated responses | Risk score selects log, rate-limit, or temporary block | Limits the damage of false positives |
| Feedback loop | Admins mark alerts as false alarm or confirmed attack; the model retrains | The system improves with use |
| Hybrid detection | Supervised ML for known attacks plus anomaly detection for unknown behaviour | Each approach covers the other's blind spots |
| Unified integration model | Five connection methods behind one event format | One platform protects websites, servers, networks and cloud |
| Safety-first prevention | Simulation mode, allowlists, expiry, rollback, audit logs | Automation never becomes a danger to the customer |

### 2.4 Who it is for

- **Primary users:** administrators and owners of small and medium organisations who need security without a dedicated team.
- **Secondary users:** security analysts who want a central view across many systems.
- **Development context:** the project also serves as a learning path covering data science, machine learning, deep learning, networking, backend and frontend development.

## 3. Scope

### 3.1 In scope

- All five integration methods: API, reverse proxy, agent, network and cloud.
- Supervised ML classification, anomaly detection and deep learning models.
- An AI analysis layer using a large language model.
- A risk engine and a graduated response (IPS) engine.
- A web dashboard with alerts, analytics, reports and administration.
- A feedback loop with periodic retraining.
- Multi-tenancy with API keys, per-customer policies and isolation.
- A safety and hardening layer.

### 3.2 Out of scope (initially)

- Writing a custom packet-filtering engine from scratch. CyberShield integrates established enforcement technologies (Suricata, Linux Netfilter) rather than replacing them.
- Endpoint antivirus or malware reverse engineering.
- Offensive security tooling. CyberShield only defends.

### 3.3 Constraints and ground rules

- Simulation mode stays on until enforcement has been tested in an isolated lab you own.
- Every block has an expiry. No permanent automatic blocks.
- Allowlists always override model decisions.
- High-impact actions can require human approval.
- Every adapter ships with a replay test, so each integration can be verified without live traffic.
- Testing with real attack traffic happens only on systems you own or are explicitly authorised to test.

## 4. System Overview and Architecture

### 4.1 High-level architecture

```
 INPUT ADAPTERS (collect)                      OUTPUT ADAPTERS (enforce)
 ├─ API integration (FastAPI)                  ├─ Reverse proxy block / rate limit
 ├─ Reverse proxy (Nginx/OpenResty)            ├─ Suricata / Netfilter / NFQUEUE
 ├─ Network (Scapy, Zeek, SPAN/TAP)            ├─ Agent commands
 ├─ Agents (Python/Go, Wazuh)                  ├─ Cloud firewall APIs (AWS/Azure/GCP)
 └─ Cloud logs (AWS/Azure/GCP)                 └─ API decision returned to the caller
          |                                              ^
          v                                              |
   NORMALIZER -> unified event schema                    |
          |                                              |
          v                                              |
   FEATURE ENGINE -> DETECTION -> AI ANALYSIS -> RISK ENGINE -> GRADUATED RESPONSE
                      |               |                         (log / rate-limit /
                      |               |                          temp block, with
                      v               v                          allowlists + expiry)
                Supervised ML    LLM explainer
                Anomaly detection
                Deep learning
          |
          v
   POSTGRESQL + REDIS/CELERY -> DASHBOARD (React) -> FEEDBACK LOOP -> RETRAINING
```

### 4.2 The processing pipeline, step by step

1. **Collection.** An input adapter receives raw data from a connected system.
2. **Normalisation.** The adapter converts the data into the unified event schema.
3. **Authentication and tenant tagging.** The API key identifies the customer and the protected system. Events from unknown keys are rejected.
4. **Feature extraction.** The feature engine turns the event, plus recent history for that source, into numeric features.
5. **Detection.** The supervised classifier, the anomaly detector and (later) deep learning models each produce a score.
6. **AI analysis.** The AI layer adds context and writes a plain-language explanation.
7. **Risk assessment.** The risk engine combines model scores, context, asset importance and history into a single 0-100 risk score.
8. **Response selection.** The graduated response engine picks an action according to the tenant's policy, after checking allowlists, simulation mode and approval rules.
9. **Enforcement.** The matching output adapter carries out the action, or in simulation mode records what it would have done.
10. **Storage and notification.** The event, decision, explanation and audit entry are stored; the dashboard updates in real time.
11. **Feedback.** The administrator confirms or rejects the alert. Verdicts become labelled training data.
12. **Retraining.** Models are periodically retrained and re-evaluated before replacing the live version.

### 4.3 Design principles

- **Adapters at the edges, one core in the middle.** New integrations never change the core.
- **Fail safe.** If a component fails, the system allows traffic and raises an alert rather than blocking everything.
- **Explainable decisions.** Every decision records the scores, features and reasoning behind it.
- **Tenant isolation by default.** Data, models settings, policies and keys are separated per customer.
- **Reversible actions.** Every enforcement action can be undone, and expires automatically.
- **Replaceable models.** Models are versioned artefacts that can be swapped or rolled back without code changes.

## 5. The Unified Event Schema

The unified event schema is the contract between adapters and the core. Whatever the source, every event is converted into this shape before the detection engine sees it.

```json
{
  "event_id": "evt_01HXYZ",
  "tenant_id": "company_a",
  "system_id": "web_store_01",
  "source": "reverse_proxy",
  "timestamp": "2026-12-03T10:15:00Z",
  "source_ip": "192.0.2.45",
  "destination": "203.0.113.10:443",
  "event_type": "http_request",
  "details": { "path": "/login", "method": "POST", "status": 401, "user_agent": "..." }
}
```

### 5.1 Event types

| Event type | Produced by | Typical details |
| --- | --- | --- |
| http\_request | API, reverse proxy | path, method, status, headers, payload size |
| auth\_event | API, agent, cloud | username, success or failure, location, method |
| network\_flow | Network sensor | protocol, ports, bytes, packets, duration, flags |
| host\_event | Agent | process name, command line, file change, resource usage |
| cloud\_event | Cloud adapter | service, API call, principal, resource |
| decision\_feedback | Dashboard | alert id, verdict (false alarm or confirmed), admin id |

### 5.2 Schema rules

- Required fields: tenant, system, source, timestamp, source IP, event type.
- All timestamps are UTC in ISO 8601.
- The schema is versioned. Adapters declare which version they emit, and the normaliser upgrades older versions.
- Sensitive values (passwords, tokens, personal data) are never stored; adapters strip or hash them before sending.
- Each adapter has a replay test containing sample raw inputs and the expected normalised output.

## 6. Core Modules in Detail

### 6.1 Integration adapters (input)

Covered fully in Section 7. Each adapter authenticates the sender, validates the payload, converts it to the unified schema and forwards it to the ingestion queue.

### 6.2 Ingestion and normaliser

- Accepts events over REST, WebSockets or message queues.
- Validates against the schema with Pydantic.
- Applies rate limits per API key to protect CyberShield itself.
- Places events on a Redis queue so detection never blocks collection.

### 6.3 Feature engine

The feature engine converts events into numbers the models can use. It works at two levels:

- **Per-event features:** protocol, port, payload size, path depth, special-character counts, status codes.
- **Windowed features:** rolling counts and rates per source IP and per account, such as failed logins in the last 2 minutes, distinct ports contacted in the last 30 seconds, requests per second, bytes sent per minute, and the ratio of error responses.

For the NSL-KDD and CICIDS datasets, the same feature names used in training must be produced at prediction time. The feature engine and the training code therefore share one feature definition module, which prevents training-serving mismatch.

### 6.4 Detection engine

The detection engine hosts several models behind one interface. Each returns a score between 0 and 1 and a label.

| Model | Purpose | Data | Output |
| --- | --- | --- | --- |
| Random Forest / XGBoost classifier | Recognise known attack categories | Labelled network and web datasets | Attack probability and class |
| Isolation Forest | Flag behaviour unlike normal | Normal traffic from the customer's own systems | Anomaly score |
| Autoencoder | Detect deviations from learned normal patterns | Normal traffic | Reconstruction error |
| CNN | Learn patterns in traffic representations | Flow or payload representations | Attack probability |
| LSTM | Detect time-dependent, multi-step attacks | Sequences of events | Sequence risk |
| K-Means (analysis) | Group similar activity for investigation and reports | Alert history | Cluster labels |

Supervised models catch known attacks accurately. Anomaly models catch new ones but produce more false alarms. Combining them is the hybrid strategy that CyberShield uses.

### 6.5 AI analysis layer (LLM)

This layer provides intelligent explanation and decision support. It does **not** make blocking decisions on its own; it enriches them.

- Receives the alert, the key features, model scores and relevant history for the same source.
- Produces: a short plain-language summary, the likely attack type, why the system suspects it, what action was taken, and recommended follow-up (for example, enable two-factor login).
- Uses a structured prompt template and returns structured JSON so the dashboard can display it consistently.
- Never sends secrets or raw personal data to the LLM; inputs are filtered to the minimum needed.
- Has a fallback: if the LLM is unavailable, a template-based explanation is used so alerts are never delayed.
- Optionally correlates multiple alerts into one incident (for example, a port scan followed by a login attempt from the same address).

### 6.6 Risk engine

The risk engine combines signals into one score from 0 to 100.

- **Inputs:** classifier probability, anomaly score, deep-learning scores, AI context flags, asset importance (a payment server matters more than a test site), the source's history, and threat intelligence such as known bad IP lists.
- **Output:** risk score, severity level (low, medium, high, critical) and a confidence value.
- **Tuning:** weights and thresholds are tuned using precision and recall measured on validation data, and adjusted per tenant policy.

Example output:

```json
{ "attack": "brute_force", "confidence": 0.98, "severity": "critical", "risk_score": 95 }
```

### 6.7 Graduated response engine (the IPS)

Instead of a binary block or allow, the risk score selects a proportional action.

| Risk score | Level | Default action | Details |
| --- | --- | --- | --- |
| 0-39 | Low | Log | Record and monitor only |
| 40-79 | Medium | Rate limit / challenge | Slow the source, optionally require a CAPTCHA or extra verification |
| 80-100 | High | Temporary block | Block for a limited time (for example 30 minutes) that expires automatically |
| Repeated high risk | Critical | Escalate | Longer block, notify administrator, optionally require human approval |

The thresholds above are starting values. They are tuned later from real precision and recall numbers and can be overridden in each tenant's policy.

Before any action runs, the engine checks, in order:

1. Is the source on the tenant's allowlist? If so, never act.
2. Is enforcement enabled for this system, or is it in simulation mode?
3. Does the action require human approval under the tenant's policy?
4. Is the confidence above the minimum threshold for this action?
5. Has the action been rate-limited to avoid mass blocking (a cap on blocks per minute)?

In simulation mode the engine records "would have blocked" decisions, letting customers see what CyberShield would do before they trust it.

### 6.8 Storage and queues

| Store | Contents |
| --- | --- |
| PostgreSQL | Tenants, systems, API keys, events, alerts, decisions, explanations, feedback, policies, audit log, model registry |
| Redis | Event queue, rate-limit counters, short-lived block lists, caching |
| Celery workers | Background tasks: feature computation, model inference at scale, LLM calls, retraining jobs, report generation |
| Object storage or filesystem | Trained model files, datasets, exported reports |

Retention policies control how long raw events are kept, and old data is archived or deleted according to each customer's settings.

### 6.9 Dashboard

A React application using WebSockets for live updates.

- **Overview:** total connections, events per second, active alerts, blocked sources, system health.
- **Alerts:** list with severity, attack type, AI explanation, action taken, and buttons for *False alarm* and *Confirmed attack*.
- **Attack analytics:** most common attacks, attack timeline, top source IPs and countries, charts of trends.
- **Blocked and rate-limited sources:** list with expiry times and a one-click *Unblock*.
- **Systems:** registered websites, servers, networks and cloud accounts, with connection status and setup instructions.
- **Policies:** thresholds, allowlists, approval rules, simulation or enforcement mode, kill switch.
- **Reports:** scheduled and on-demand security reports in PDF.
- **Audit log:** who changed what, and every automatic action taken.
- **Administration:** users, roles, API keys, billing plan (for the commercial version).

### 6.10 Feedback loop and retraining

- Each alert shows the admin a verdict control. Verdicts are stored with the original features.
- A scheduled job assembles a retraining set from the original dataset plus verified feedback, giving extra weight to corrected false positives.
- The new model is trained as a *candidate*, evaluated on a held-out test set and on recent feedback, and compared with the live model.
- It is promoted only if precision and recall meet the defined gates; otherwise it is discarded. Every model version is recorded in the model registry and can be rolled back.
- Feedback is validated to reduce the risk of a malicious or mistaken user poisoning the training data (for example, limiting how much any single account can change the model).

### 6.11 Multi-tenancy

- Each customer is a tenant with a unique identifier.
- Every table row carries a tenant ID, and every query filters by it. Access control is enforced in the backend, not only the interface.
- Each protected system has its own API key, which can be rotated or revoked.
- Roles: owner, administrator, analyst (read-only), and auditor.
- Per-tenant policies include thresholds, allowlists, simulation mode, approval requirements, notification channels and data retention.
- Plans can be based on the number of protected systems, traffic volume or enabled features.

### 6.12 Safety layer

The safety layer cuts across every module. It includes allowlists, confidence thresholds, expiring blocks, maximum-blocks-per-minute caps, human approval for high-impact actions, a per-tenant kill switch, simulation mode, full audit logs and rollback of any action. Section 10 covers it in detail.

## 7. The Five Integration Methods

Every integration has two directions: **data in** (the other system sends CyberShield what it sees) and **decisions out** (something enforces CyberShield's verdict). CyberShield never reaches into a system uninvited. Each customer chooses the connection methods that fit what they protect, and several can be combined.

| Method | Customer does | Data in | Enforcement out | Best for |
| --- | --- | --- | --- | --- |
| API | Adds a few lines of code or a plugin | App POSTs events to CyberShield | Decision returned; the app enforces it | Custom apps, APIs, demos |
| Reverse proxy | Routes domain traffic through the CyberShield gateway | Gateway sees every HTTP request | Gateway blocks or rate-limits directly | Websites |
| Agent | Installs a lightweight agent on each server | Agent ships logs, processes and login events | Platform sends commands to the agent | Servers, databases |
| Network | Mirrors traffic to a sensor, or routes through an inline gateway | Sensor captures packets | Inline: Suricata and Netfilter. Mirror: detection only | Company networks |
| Cloud | Grants CyberShield scoped access to the cloud account | Pulls logs through cloud APIs | Calls cloud firewall APIs | Cloud workloads |

### 7.1 API integration

**How it works.** CyberShield exposes a FastAPI service. A customer's application sends security events (for example login attempts, form submissions or request metadata) to the `/analyze` endpoint using its API key. CyberShield returns a decision.

```json
{
  "source_ip": "192.0.2.45",
  "threat_detected": true,
  "attack_type": "brute_force",
  "risk_score": 97,
  "recommended_action": "block",
  "simulated": true
}
```

**Components.**

- REST endpoints for single events and batches, plus WebSockets for streaming.
- API key authentication, tenant resolution and per-key rate limits.
- Client SDKs or code snippets (Python, JavaScript, PHP) so integration takes minutes.
- Optional plugins for common platforms such as WordPress.

**Enforcement.** The decision is advice. The customer's application must choose to obey it. This is the simplest method and the first to be built.

**Limits.** Only sees what the application chooses to send. Adds a small amount of latency per call, so the SDK supports asynchronous reporting for non-critical events.

### 7.2 Reverse proxy integration

**How it works.** A security gateway sits between visitors and the customer's web server. All HTTP traffic passes through it. The customer points their domain's DNS (or their load balancer) to the gateway, which forwards clean traffic to the real server.

**What the gateway inspects.** Request frequency, source IP, headers, URL patterns, query strings, request bodies, cookies and behavioural patterns across a session.

**What it can do.** Allow, block, rate-limit, challenge or temporarily restrict a source, enforced directly with no cooperation needed from the customer's application.

**Technology.** Nginx or OpenResty (Lua) for the high-performance data path, with a call to the CyberShield detection service for scoring. To keep latency low, the gateway uses local fast rules and a cache for obvious cases and sends ambiguous requests for ML scoring.

**Requires.** A web-attack model trained on HTTP-level data such as CSIC 2010, because network datasets like NSL-KDD do not describe HTTP requests. TLS must be terminated at the gateway so requests can be inspected.

**Limits.** The gateway becomes critical infrastructure, so it needs high availability and fail-open behaviour.

### 7.3 Agent-based integration

**How it works.** A lightweight agent (Python or Go) is installed on each protected machine. It collects security-relevant information and sends it to the central platform over an authenticated, encrypted channel. The platform can send approved commands back.

**What agents collect.** Failed and successful logins, suspicious or unexpected processes, resource usage spikes, unusual outbound connections, file integrity changes, and application security events.

**What agents can do.** Add a local firewall rule to block an address, terminate a flagged process (only if the policy allows it), isolate a host, or collect more evidence.

**Technology.** Python or Go agents. On Linux, integration with Wazuh can provide a mature collection layer so CyberShield does not reinvent log collection.

**Design requirements.** Small resource footprint, secure enrolment with a one-time token, certificate-based identity, offline buffering when the connection drops, signed command messages, and automatic updates.

### 7.4 Network-level integration

**How it works.** A CyberShield sensor monitors network traffic. There are two modes.

- **Passive (mirror) mode:** the sensor receives a copy of traffic via a SPAN port or network TAP. It can detect threats but cannot stop traffic itself.
- **Inline mode:** traffic flows through the CyberShield gateway, so it can enforce decisions.

**Components.**

| Technology | Purpose |
| --- | --- |
| Scapy | Packet capture and analysis in Python |
| Zeek | Rich network activity logs |
| Suricata | Signature-based IDS/IPS engine (known attacks) |
| CICFlowMeter | Converts packets into flow features for the ML models |
| Linux Netfilter / nftables | Packet filtering and blocking |
| NFQUEUE | Passes selected packets to user space for inspection |

**Hybrid detection.** Suricata handles known signatures quickly. CyberShield's ML models handle unusual behaviour. Their outputs are merged in the risk engine.

**Limits.** Encrypted traffic hides content, so detection relies on metadata and behaviour. Inline deployment carries the highest operational risk and must be tested thoroughly in a lab.

### 7.5 Cloud integration

**How it works.** The customer grants CyberShield scoped access to their cloud account (AWS, Azure or Google Cloud). CyberShield reads security logs, firewall events, load balancer logs and audit trails, and can call approved APIs to respond.

**What it reads.** AWS CloudTrail and VPC Flow Logs, Azure Activity and NSG flow logs, Google Cloud Audit and VPC logs, WAF and load balancer logs.

**What it can do.** Update a security group, network ACL or cloud firewall rule to block a source address, revoke a suspicious session, or raise an alert in the cloud provider's security tools.

**Security model.** Least privilege. Read-only access by default, with write permissions granted separately and narrowly scoped to specific actions. Credentials are stored encrypted, and customers can revoke access at any time.

### 7.6 Onboarding flow for a customer

1. The customer signs up and a tenant is created.
2. They register what they protect: a website, server, network or cloud account.
3. CyberShield issues an API key (or enrolment token) per system.
4. They install the matching connector: SDK snippet, proxy configuration, agent, sensor, or cloud role.
5. A connection test confirms events are arriving, and the system shows as *Connected* on the dashboard.
6. The system starts in **simulation mode**. The customer reviews what CyberShield would have done.
7. When confident, they enable enforcement, system by system, with allowlists configured and the kill switch available.

### 7.7 How decisions are enforced, per method

| Method | Enforcement capability |
| --- | --- |
| API | Advisory only; the customer's application chooses to obey |
| Reverse proxy | Direct: block, rate-limit, challenge |
| Agent | Direct on the host: local firewall rules and approved commands |
| Network, inline | Direct: Suricata or Netfilter rules |
| Network, mirror | Detection only; needs an inline enforcement point to prevent |
| Cloud | Indirect through cloud firewall and security group APIs |

## 8. Technology Stack

| Layer | Technology |
| --- | --- |
| Language | Python (core, ML, agents), Go (optional high-performance agent), JavaScript or TypeScript (dashboard) |
| Data processing | Pandas, NumPy |
| Traditional ML | Scikit-learn, XGBoost |
| Deep learning | PyTorch |
| AI analysis | LLM API with structured JSON output |
| Backend | FastAPI, Pydantic, Uvicorn |
| Queues and workers | Redis, Celery |
| Database | PostgreSQL (SQLite during early development) |
| Network tools | Scapy, Zeek, Suricata, CICFlowMeter, Linux Netfilter, NFQUEUE |
| Web gateway | Nginx or OpenResty |
| Host monitoring | Custom agents, Wazuh |
| Frontend | React, WebSockets, a charting library |
| Authentication | API keys, JWT, role-based access control |
| Deployment | Docker, Docker Compose, later Kubernetes |
| Testing | Pytest, replay tests, a virtual lab (VirtualBox, VMware or cloud VMs you own) |
| Monitoring | Logging, metrics and health checks for CyberShield itself |

## 9. Machine Learning and AI Strategy

### 9.1 What the ML does, in plain terms

Machine learning here means learning from labelled examples. The model sees thousands of network connections or web requests marked "normal" or "attack" and learns which features tend to go with attacks. Given new traffic, it predicts which kind it is. The ML pipeline always has the same stages: **load data, clean it, engineer features, train, evaluate, deploy, monitor.**

### 9.2 Detection approaches

| Approach | Strength | Weakness | Role in CyberShield |
| --- | --- | --- | --- |
| Supervised classification | Accurate on known attack types | Blind to new attacks | Primary detector for known attacks |
| Anomaly detection | Can flag unseen behaviour | More false positives | Second detector, lower weight until tuned |
| Deep learning (CNN, LSTM, Autoencoder) | Learns complex and sequential patterns | Needs more data and compute | Advanced layer added after the baseline works |
| Rule and signature detection (Suricata) | Fast, precise on known signatures | Cannot generalise | Complements ML in the network path |
| Behavioural analysis | Finds compromised accounts and insiders | Needs history per user or device | Used for login and host events |

### 9.3 Datasets

| Purpose | Dataset | Notes |
| --- | --- | --- |
| Learning and baseline network model | NSL-KDD | Small and beginner-friendly. The test file contains attack types absent from training, so expect roughly 75-80% accuracy |
| Realistic network detection | CICIDS2017, CSE-CIC-IDS2018 | Modern flow-based features, many attack types, large files |
| Alternative network benchmark | UNSW-NB15 | Different attack categories, good for cross-dataset testing |
| Web attacks | CSIC 2010 and similar HTTP datasets | Needed for the reverse proxy and API methods |
| Server and agent events | Self-generated auth logs, Wazuh events | Created in your own lab |
| Anomaly baselines | Your own captured normal traffic | Each customer's normal differs |

Benchmark datasets differ from live traffic, so expect a drop in performance in real use. This is why CyberShield includes feedback and retraining.

### 9.4 Evaluation metrics

Accuracy alone is misleading in security because attacks are often rare. CyberShield tracks:

- **Precision:** of everything flagged as an attack, how much really was. Low precision means legitimate users get blocked.
- **Recall:** of all real attacks, how many were caught. Low recall means attacks slip through.
- **F1 score:** the balance of precision and recall.
- **False positive rate:** the share of normal traffic wrongly flagged.
- **Confusion matrix and ROC/PR curves:** to choose thresholds.
- **Per-class recall:** to see which attack types are being missed.
- **Detection latency:** time from event to decision.
- **Operational metrics:** alerts per day, share of alerts confirmed by admins, and number of blocks later reversed.

**Target (to be refined after Phase 1):** at least 90% recall on known attack classes with a low false positive rate on normal traffic.

### 9.5 Model lifecycle

1. Train candidate model and record the dataset version, feature list, parameters and metrics.
2. Evaluate on held-out data and on recent feedback.
3. Register the model in the model registry with a version number.
4. Deploy in shadow mode (scores recorded, no actions taken).
5. Promote to live if it meets the gates; keep the previous version for instant rollback.
6. Monitor for drift: changing input distributions, falling precision, rising false alarm reports.

### 9.6 AI (LLM) responsibilities and limits

- Explains alerts, summarises incidents, and recommends next steps.
- Can help administrators by answering questions about their security data in plain language.
- Does not directly trigger blocks. Enforcement always comes from the risk engine and policy.
- Prompts and outputs are logged for quality review. Inputs are minimised and sanitised, and user-controlled data (such as request paths) is treated as untrusted to avoid prompt injection.

## 10. Security, Safety and Privacy

### 10.1 Safety controls on automated prevention

| Control | Purpose |
| --- | --- |
| Simulation mode | Shows "would block" decisions without acting. On by default for every new system |
| Allowlists | Trusted IPs, accounts and services that are never acted on |
| Confidence thresholds | An action runs only if the model is confident enough |
| Expiring blocks | Every block ends automatically |
| Block caps | A maximum number of blocks per minute prevents mass-blocking incidents |
| Human approval | Required for high-impact actions, as set by policy |
| Kill switch | One click disables all enforcement for a system or tenant |
| Rollback | Any action can be reversed and is logged |
| Fail-open behaviour | If CyberShield is down, protected systems keep running |

### 10.2 Securing CyberShield itself

- All communication encrypted with TLS; agents use certificate-based identity.
- API keys hashed in the database, rotatable and revocable, with per-key rate limits.
- Role-based access control and optional two-factor login for dashboard users.
- Strict tenant isolation enforced in backend queries and tested with automated cross-tenant access tests.
- Secrets stored in a secrets manager, never in source code.
- Input validation on every endpoint, protection against injection and denial of service on CyberShield's own APIs.
- Signed commands to agents and signed model artefacts to prevent tampering.
- Dependency scanning and regular updates.
- Audit logs that cannot be edited by tenant users.

### 10.3 Privacy and compliance

- Collect only what detection needs. Strip or hash passwords, tokens and personal data at the adapter.
- Configurable retention and deletion per tenant.
- Data stays within the tenant's boundary and is never used to train another tenant's model without consent.
- Customers must have the right to monitor the systems they connect. Terms of service should say so clearly.
- Review applicable regulations (for example Kenya's Data Protection Act and GDPR if serving European customers) before commercial launch.

### 10.4 Ethical use

CyberShield is a defensive product. Testing involves generating attack traffic, so it is done only in isolated labs, on virtual machines and networks you own, or with written authorisation. Attack tools are used only to produce test traffic for defence.

## 11. Development Phases

The core is shared, so it is built first and integrations are added one at a time. Phases 1-6 produce a working, demonstrable CyberShield. Phases 7-10 widen it to every integration and prepare it for real customers. Each phase lists its goals, tasks, deliverables and the exit criteria that must be met before moving on. Time estimates assume part-time work by one developer and should be adjusted to your pace.

### Phase 0: Project setup (about 1 week)

**Goal:** a clean working environment and shared understanding of the plan.

**Tasks**

- Install Python, Git, an editor, Docker and a virtual environment tool.
- Create the repository and the folder structure (see Appendix A).
- Set up version control conventions: branches, commit messages, a changelog.
- Write the project charter from Sections 1-3 of this document.
- Set up a task board listing every phase and its tasks.
- Prepare a lab: two or three virtual machines you own (a victim web server, an attacker machine, and a CyberShield machine) on an isolated virtual network.

**Deliverables:** repository, lab network, task board, project charter.

**Exit criteria:** the lab VMs can talk to each other and are isolated from the internet and your other devices.

### Phase 1: Foundation, ML basics and baseline model (about 3-4 weeks)

**Goal:** understand the ML workflow and produce a baseline network intrusion model.

**Learning tasks**

- Python data handling with Pandas and NumPy.
- Core ML concepts: features, labels, train/test split, overfitting, cross-validation.
- Scikit-learn: Random Forest, Decision Trees, SVM, K-Means.
- Metrics: precision, recall, F1, confusion matrix.
- Basic networking: IP, TCP, UDP, ICMP, ports, flows, common attacks.

**Build tasks**

- Download NSL-KDD and explore it: class balance, feature meanings, missing values.
- Build a preprocessing pipeline: encode categorical columns (protocol\_type, service, flag), scale where needed.
- Train a Random Forest and then XGBoost for binary classification (normal vs attack).
- Extend to multi-class (normal, DoS, probe, R2L, U2R).
- Evaluate on the separate test file; analyse which attack types are missed.
- Save the trained pipeline with joblib and record metrics in a notebook or report.
- Tune hyperparameters and compare models in a results table.

**Deliverables:** reproducible training script, saved baseline model, evaluation report, shared feature definition module.

**Exit criteria:** the model trains from a single command, results are reproducible, and you can explain every metric in the report.

### Phase 2: Core platform, unified schema and detection API (about 3-4 weeks)

**Goal:** a running detection service that any application can call. This also delivers the API integration.

**Tasks**

- Define the unified event schema (Section 5) as Pydantic models, with versioning.
- Build the FastAPI app with endpoints: `/analyze` (single event), `/analyze/batch`, `/health`.
- Build the feature engine, including windowed features per source IP held in Redis or an in-memory store.
- Load the model from the registry folder and expose its version in responses.
- Implement API key authentication and tenant resolution (initially a simple key table).
- Implement per-key rate limiting.
- Return a standard decision object: attack type, probability, risk score, recommended action.
- Write replay tests with sample events and expected outputs.
- Build a Python SDK snippet and a small demo website that sends login events to `/analyze`.

**Deliverables:** working detection API with documentation (the auto-generated `/docs` page plus a written guide), SDK snippet, demo site, automated tests.

**Exit criteria:** the demo site sends events, receives decisions, and tests pass. Latency per call is measured and recorded.

### Phase 3: Graduated response engine in simulation (about 2-3 weeks)

**Goal:** turn scores into proportional actions with every safety control in place, still without touching real traffic.

**Tasks**

- Build the risk engine that combines classifier output and context into a 0-100 score.
- Implement the response policy: low logs, medium rate-limits, high temporarily blocks, repeated high escalates.
- Implement allowlists, confidence thresholds, expiry timers, block caps, and the approval workflow.
- Implement the output adapter interface (one `enforce(action)` and one `revert(action)` method), with a **simulated adapter** that only records what would have happened.
- Tune thresholds using precision and recall on validation data; document the chosen values and reasoning.
- Add an in-memory block list with automatic expiry.
- Write tests: allowlisted address is never acted on, blocks expire, caps are respected, rollback works.

**Deliverables:** response engine, simulated output adapter, tuned thresholds document, test suite.

**Exit criteria:** a scripted brute-force scenario is detected, escalates from log to rate-limit to simulated block, and the block expires on schedule.

### Phase 4: Storage and dashboard (about 4-5 weeks)

**Goal:** persistent data and a usable interface.

**Tasks**

- Design the PostgreSQL schema: tenants, users, systems, api\_keys, events, alerts, decisions, explanations, feedback, policies, audit\_log, model\_registry. Use migrations (for example Alembic).
- Move from SQLite to PostgreSQL and add indexes for time-based queries.
- Add Redis and Celery so event processing runs asynchronously.
- Build the React dashboard: overview, alerts list, alert detail, blocked sources, analytics charts, systems page, policies page, audit log.
- Add real-time updates through WebSockets.
- Add user login, roles, and session handling.
- Implement retention jobs and basic report export.

**Deliverables:** database with migrations, background workers, working dashboard.

**Exit criteria:** running the demo attack scenario shows live alerts and decisions on the dashboard, and the data survives a restart.

### Phase 5: AI explainer (about 2-3 weeks)

**Goal:** plain-language explanations and recommendations for every alert.

**Tasks**

- Design the prompt template and the structured JSON output (summary, likely attack type, evidence, action taken, recommended steps, confidence).
- Build the input filter that removes secrets and personal data and limits what is sent to the LLM.
- Run explanation generation as a background task so detection is never delayed.
- Add the template-based fallback for when the LLM is unavailable or slow.
- Add incident grouping: link related alerts from the same source into one story.
- Display explanations in the alert detail page.
- Defend against prompt injection from attacker-controlled fields such as paths or user agents.
- Create a test set of alerts and review explanation quality manually.

**Deliverables:** AI explanation service, fallback, incident grouping, quality review notes.

**Exit criteria:** every alert on the dashboard has a clear explanation, and a deliberately malicious request string cannot change the explainer's behaviour.

### Phase 6: Feedback loop and retraining (about 2-3 weeks)

**Goal:** the system learns from administrator verdicts.

**Tasks**

- Add *False alarm* and *Confirmed attack* controls to the alert page and a `/feedback` endpoint.
- Store each verdict with the original features, model version and admin identity.
- Build the retraining pipeline: combine the base dataset with verified feedback, weight corrected false positives, train a candidate model.
- Build the evaluation gate: the candidate must match or beat the live model on precision and recall over a held-out set and recent feedback.
- Build the model registry with versions, metrics and one-command rollback.
- Run candidates in shadow mode before promotion.
- Add poisoning protections: limits on how much one account can influence retraining, review of unusual feedback patterns.
- Schedule retraining (for example weekly) through Celery, and add drift monitoring.
- Show feedback statistics on the dashboard: false alarm rate over time.

**Deliverables:** feedback API and UI, retraining pipeline, model registry, drift report.

**Exit criteria:** a demonstrated case where repeated false-alarm feedback on a pattern reduces its risk score after retraining, with the old model still available for rollback.

**Milestone: at the end of Phase 6 CyberShield is a complete, demonstrable product.** It detects, explains, responds proportionally and learns, with the API integration working end to end.

### Phase 7: Additional integrations (about 8-12 weeks, built in this order)

Each integration is delivered as an input adapter, an output adapter where enforcement is possible, a connection test, setup documentation, and a replay test. Easiest first.

#### 7A. Reverse proxy and web-attack model (about 2-3 weeks)

- Obtain a web-attack dataset (CSIC 2010 or similar) and build request-level features: path length and depth, count of special characters, SQL and script keywords, parameter count, encoded characters, payload entropy, request rate per source.
- Train and evaluate a web-attack classifier (SQL injection, cross-site scripting, path traversal, malicious bots), reporting per-class precision and recall.
- Build the gateway with Nginx or OpenResty: forward requests to the demo site, call CyberShield for scoring, apply allow, block, rate-limit or challenge.
- Add a local cache and fast rules so obvious cases do not wait for ML scoring; define the latency budget (for example under 50 ms added per request).
- Configure TLS termination and header forwarding for the real client IP.
- Implement fail-open behaviour and high-availability notes.
- Test with a vulnerable demo application in the lab (a deliberately vulnerable app you run yourself), using standard test payloads.

**Exit criteria:** common web attacks against the demo site are detected and blocked at the gateway while normal browsing is unaffected, with measured added latency.

#### 7B. Agent integration (about 3-4 weeks)

- Design the agent protocol: enrolment with a one-time token, certificate identity, heartbeat, event upload, command download, signed messages.
- Build the agent in Python first (Go later if resource use matters): collect auth logs, failed logins, process starts, outbound connections, file integrity changes and resource usage.
- Add offline buffering and retry.
- Create the host-event feature set and train a model for brute force, suspicious process and unusual outbound traffic using lab-generated data.
- Implement agent-side enforcement: add or remove a firewall rule, with expiry enforced locally in case the server is unreachable.
- Evaluate Wazuh integration as the collection layer for Linux servers.
- Build agent packaging (Debian package, systemd service) and an installation command shown in the dashboard.
- Test enrolment, revocation, tampering attempts and network failures.

**Exit criteria:** an agent on a lab server reports login attacks, CyberShield scores them, and an approved block command is applied and expires on time.

#### 7C. Network integration (about 3-4 weeks)

- Build the sensor: capture with Scapy and Zeek, produce flow features with CICFlowMeter or equivalent so they match the training features.
- Retrain or fine-tune the network model on CICIDS2017 and CSE-CIC-IDS2018, comparing against the NSL-KDD baseline and testing across datasets.
- Deploy Suricata alongside the sensor and merge its alerts into the unified event stream.
- Implement the hybrid logic in the risk engine: signature hits and ML scores combined.
- Mirror mode: connect to a virtual SPAN port in the lab; detection and alerting only.
- Inline mode: build the lab gateway using Netfilter and NFQUEUE (see Phase 9 for enforcement).
- Handle high traffic: batching, sampling and backpressure so the sensor never overloads.
- Test with replayed traffic captures and lab-generated scans, floods and brute-force attempts.

**Exit criteria:** replayed and lab attack traffic is detected in mirror mode, with alerts appearing on the dashboard, and the sensor keeps up with the target traffic rate.

#### 7D. Cloud integration (about 3-4 weeks)

- Choose the first provider (AWS is a common start) and build a cloud adapter that reads CloudTrail, VPC Flow Logs and load balancer logs.
- Write the least-privilege role definition and a setup guide the customer follows to grant access; read-only first.
- Normalise cloud logs into the unified schema and add cloud-specific features (unusual API calls, access from new regions, privilege changes).
- Add the cloud output adapter: update a security group or network ACL to block an address, with expiry and approval rules. Disabled until Phase 9.
- Repeat for Azure and Google Cloud, reusing the adapter interface.
- Test with a small cloud account you own, using budget alerts to avoid unexpected cost.

**Exit criteria:** suspicious activity in your test cloud account is detected and shown on the dashboard, and the simulated cloud block action is recorded correctly.

### Phase 8: Advanced detection (about 4-6 weeks)

**Goal:** catch unknown and multi-step attacks, completing the hybrid detection strategy.

**Tasks**

- Add Isolation Forest trained on each system's own normal traffic; calibrate its score so it contributes safely to the risk score.
- Build an Autoencoder in PyTorch and use reconstruction error as an anomaly score.
- Build a CNN on flow-based representations and compare it with XGBoost, keeping it only if it adds value.
- Build an LSTM over event sequences to detect multi-step attacks such as scan, then probe, then login attempts.
- Add K-Means clustering to group similar alerts and support the analytics page.
- Create the ensemble logic and calibrate each model's weight on validation data.
- Add behavioural profiles per user and device for login location, time and data volume.
- Add threat intelligence feeds (known malicious IP lists) as a feature and a risk factor.
- Run model comparison experiments and record them in an experiment tracker (for example MLflow).
- Evaluate on attack types held out from training to measure how well unknown attacks are detected.

**Deliverables:** advanced models, ensemble, experiment results, updated risk engine.

**Exit criteria:** the ensemble measurably improves recall on unseen attack types without an unacceptable rise in false positives.

### Phase 9: Real enforcement, lab only first (about 4-6 weeks)

**Goal:** replace simulated actions with real enforcement, safely.

**Tasks**

- Implement real output adapters one at a time: proxy block lists, agent firewall commands, Netfilter and NFQUEUE rules, Suricata drop rules, cloud security group updates.
- Keep the common interface so the response engine does not change.
- Test each adapter in the isolated lab with the attack scenarios, confirming that allowlisted sources are never blocked and every block expires.
- Run a long shadow period comparing "would block" decisions with confirmed outcomes, and compute the real false positive rate.
- Test failure cases: CyberShield down, database down, adapter errors, partial network failure. The result must be fail-open with an alert.
- Test the kill switch and rollback under load.
- Add canary enforcement: enable blocking for a small percentage of traffic or one test system first.
- Document the runbook for enabling enforcement and for emergency disablement.
- Only after lab success, enable enforcement on a real system you own and monitor closely.

**Deliverables:** real enforcement adapters, failure test report, enforcement runbook.

**Exit criteria:** all enforcement adapters pass safety tests, false positive rate in shadow mode meets the agreed limit, and the kill switch works every time.

### Phase 10: Multi-tenancy, hardening and launch readiness (about 5-7 weeks)

**Goal:** make CyberShield safe and usable for multiple customers.

**Tasks**

- Finalise tenant model: tenant IDs on all data, row-level isolation, per-tenant policies and retention.
- Build signup, onboarding wizard, system registration and connection tests (Section 7.6).
- Build API key management: creation, rotation, revocation, scopes.
- Add roles and permissions (owner, administrator, analyst, auditor) and optional two-factor authentication.
- Add notification channels: email, SMS or messaging integrations, and webhooks.
- Add billing and plan limits if commercialising.
- Run a security review of CyberShield itself: dependency scanning, penetration testing of its own APIs in the lab, secrets review, tenant isolation tests.
- Containerise every service with Docker, write Compose files, then move to Kubernetes if needed.
- Add CI/CD with automated tests, linting and deployment, plus backups and disaster recovery tests.
- Add observability: logs, metrics, tracing, uptime checks and alerting for CyberShield itself.
- Run load and soak tests at the target event rate.
- Write user documentation, API reference, integration guides, an administrator manual and a privacy and data handling statement.
- Run a closed pilot with one or two friendly organisations, starting in simulation mode, and gather feedback.

**Deliverables:** multi-tenant platform, deployment pipeline, documentation, pilot report.

**Exit criteria:** pilot customers are connected, no cross-tenant access is possible in tests, performance targets are met, and the pilot shows no unresolved safety issues.

## 12. Testing Strategy

| Test type | What it checks | When |
| --- | --- | --- |
| Unit tests | Individual functions: feature extraction, risk calculation, policy decisions | Every phase, run on every commit |
| Replay tests | Each adapter turns sample raw input into the expected unified events | Per adapter |
| Model tests | Metrics meet thresholds, no leakage between train and test, reproducibility | At every training run |
| Integration tests | End-to-end from event to decision to stored alert | From Phase 2 |
| Scenario tests | Scripted attack scenarios in the lab: brute force, scans, floods, injection | From Phase 3 |
| Safety tests | Allowlists, expiry, caps, approval, kill switch, rollback, fail-open | From Phase 3, repeated in Phase 9 |
| Security tests | Authentication, tenant isolation, injection, prompt injection, tampered messages | From Phase 2, intensive in Phase 10 |
| Performance tests | Latency, throughput, memory use, queue backlog | Phases 2, 7, 10 |
| Usability tests | Setup time and dashboard clarity for non-experts | Phases 4 and 10 |
| Regression tests | Previous scenarios still pass after model or code changes | Every release |

## 13. Deployment Plan

1. **Local development:** Docker Compose on your machine with API, worker, Redis, database, dashboard and demo site.
2. **Lab environment:** virtual machines for attacker, victim, sensor and gateway.
3. **Staging:** a cloud environment that mirrors production, used for pilots and load tests.
4. **Production:** containers on a managed platform, with separate databases per environment, automated backups, secrets management, TLS, monitoring and alerting.
5. **Release process:** versioned releases, database migrations tested on a copy, model promotion through shadow mode, and a rollback plan for each release.

## 14. Risks and Mitigations

| Risk | Impact | Mitigation |
| --- | --- | --- |
| False positives block legitimate users | Customer harm, loss of trust | Graduated responses, simulation mode, allowlists, expiry, feedback loop, shadow testing |
| Dataset gap between benchmarks and real traffic | Lower real-world accuracy | Test across datasets, collect lab and customer baselines, retrain from feedback |
| Scope creep from five integrations | Project never finishes | Strict phase order; only one new integration at a time; Phases 1-6 form a complete product |
| Poisoned feedback or training data | Model degraded or manipulated | Feedback limits, review of anomalies, evaluation gates, rollback |
| LLM errors or prompt injection | Misleading explanations | LLM never decides actions, input sanitising, fallback templates, quality review |
| CyberShield becomes a single point of failure | Outage for customers | Fail-open design, redundancy, health checks |
| CyberShield itself gets attacked | Compromise of many tenants | Hardening, tenant isolation, security testing, least privilege |
| Performance limits (latency or throughput) | Slow sites or dropped traffic | Local fast rules, caching, asynchronous scoring, load testing, sampling |
| Legal and privacy issues | Fines, lost customers | Data minimisation, retention controls, clear terms, regulatory review |
| Encrypted traffic limits visibility | Missed attacks | Use metadata and behaviour, proxy TLS termination, agent-level visibility |
| Operator burnout and underestimated effort | Delays | Realistic timeline, milestones, a working product at Phase 6 |

## 15. Timeline Summary

| Phase | Focus | Estimated duration | Cumulative |
| --- | --- | --- | --- |
| 0 | Setup and lab | 1 week | 1 week |
| 1 | ML foundation and baseline model | 3-4 weeks | 4-5 weeks |
| 2 | Core platform and detection API | 3-4 weeks | 7-9 weeks |
| 3 | Graduated response (simulated) | 2-3 weeks | 9-12 weeks |
| 4 | Storage and dashboard | 4-5 weeks | 13-17 weeks |
| 5 | AI explainer | 2-3 weeks | 15-20 weeks |
| 6 | Feedback loop and retraining | 2-3 weeks | 17-23 weeks |
| 7 | Proxy, agents, network, cloud | 8-12 weeks | 25-35 weeks |
| 8 | Advanced detection | 4-6 weeks | 29-41 weeks |
| 9 | Real enforcement | 4-6 weeks | 33-47 weeks |
| 10 | Multi-tenancy and launch readiness | 5-7 weeks | 38-54 weeks |

Roughly 9 to 13 months of part-time work for one developer. A working demonstrable CyberShield exists after Phase 6, about 4 to 6 months in.

## 16. Success Criteria

- Meets agreed precision and recall targets on known attacks, and improves detection of unseen attacks in Phase 8.
- A scripted attack scenario is detected, explained, responded to proportionally and visible on the dashboard.
- Each of the five integration methods can be connected with its documented setup steps and passes its replay test.
- Feedback measurably changes model behaviour after retraining, and any model version can be rolled back.
- No enforcement action can occur against an allowlisted source, and every block expires.
- Tenant isolation passes automated and manual security tests.
- The pilot customers can onboard themselves and understand the alerts without expert help.

## 17. Immediate Next Steps

1. Complete Phase 0: create the repository and the isolated lab.
2. Begin Phase 1: download NSL-KDD and train the baseline Random Forest.
3. Finalise the unified event schema and the feature definition module, which every later phase depends on.
4. Decide the first web-attack dataset and the cloud provider to target, so that Phase 7 can be planned in detail.

## Appendix A: Suggested Repository Structure

```
cybershield/
├── core/
│   ├── schema/            # unified event schema (versioned)
│   ├── features/          # feature engine, shared with training
│   ├── detection/         # model loading, ensemble, scoring
│   ├── risk/              # risk engine
│   ├── response/          # graduated response, policies, safety checks
│   └── ai/                # LLM explainer, prompts, fallback templates
├── adapters/
│   ├── input/             # api, proxy, agent, network, cloud
│   └── output/            # simulated, proxy, agent, netfilter, suricata, cloud
├── ml/
│   ├── data/              # datasets (not committed)
│   ├── notebooks/         # exploration and experiments
│   ├── training/          # training and retraining scripts
│   └── registry/          # versioned model artefacts and metrics
├── api/                   # FastAPI app, auth, tenants
├── workers/               # Celery tasks
├── agent/                 # host agent
├── sensor/                # network sensor
├── gateway/               # Nginx or OpenResty configuration
├── dashboard/             # React frontend
├── db/                    # migrations
├── lab/                   # lab setup, attack scenarios, sample captures
├── tests/                 # unit, replay, scenario, safety, security tests
├── docs/                  # user, API and administrator documentation
├── deploy/                # Docker, Compose, Kubernetes, CI/CD
└── README.md
```

## Appendix B: Glossary

| Term | Meaning |
| --- | --- |
| IDS | Intrusion Detection System: detects and alerts on suspicious activity |
| IPS | Intrusion Prevention System: detects and also acts to stop attacks |
| WAF | Web Application Firewall: filters and protects HTTP traffic to web applications |
| SPAN port / TAP | Ways to copy network traffic to a monitoring device |
| Inline | A device that traffic must pass through, so it can block |
| Reverse proxy | A server that receives requests on behalf of the real web server |
| Adapter | A component that connects one kind of system to CyberShield's core |
| Precision | Share of flagged attacks that were real |
| Recall | Share of real attacks that were caught |
| False positive | Legitimate activity wrongly flagged as an attack |
| Anomaly detection | Finding behaviour that differs from learned normal behaviour |
| Shadow mode | Running a model or policy and recording its output without acting on it |
| Drift | Change in real data over time that degrades a model |
| Multi-tenant | One platform serving many separate customers |
| Fail-open | If the security system fails, traffic is allowed rather than blocked |
| Model registry | A store of versioned models with their metrics |
