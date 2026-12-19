# Documentation Index — `agy-traffic-monitor` (`agy-mon`)

Welcome to the engineering and operations documentation for **`agy-traffic-monitor`**, a hybrid, non-root Linux network traffic monitor, statistics engine, and anomaly detector for `agy` CLI and its spawned process tree.

## Document Map

| Document | Audience | Contents |
| :--- | :--- | :--- |
| [01 — Requirements & Analysis](01-requirements-and-analysis.md) | Product, Security, Architects | Problem statement, threat model, scope & non-goals, functional & non-functional requirements matrix, Linux telemetry trade-offs |
| [02 — Architecture & Design (SDD)](02-architecture-and-design.md) | Architects, Senior Engineers | Layered architecture, Mermaid system & sequence diagrams, SQLite WAL schema (ER diagram), anomaly algorithms & math, concurrency model, security design, ADRs |
| [03 — Implementation Guide](03-implementation-guide.md) | Contributors, Maintainers | Module-by-module walkthrough, Linux `/proc` & proxy low-level mechanics, extension points (rules, sinks, APIs), testing pyramid & `devflow` workflow |
| [04 — User & Operations Guide](04-user-and-operations-guide.md) | Engineers, Operators, SREs | Global & `.venv` installation, full CLI & YAML reference, hybrid/proxy/headless/`systemd` playbooks, Web REST API, alert triage playbook, troubleshooting |

## Quick Links

- Project entry point: [`README.md`](../README.md)
- Default policy template: [`configs/default_policy.yaml`](../configs/default_policy.yaml)
- Package metadata: [`pyproject.toml`](../pyproject.toml)
- Devflow workflow config: [`devflow.yaml`](../devflow.yaml)
