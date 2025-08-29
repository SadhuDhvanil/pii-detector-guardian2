
# Deployment Proposal — Project Guardian 2.0

**Author:** Dhvanil Sadhu

## Overview
This PII detection/redaction component is lightweight, rule-based with heuristic enhancements, and suitable for near-line, low-latency environments. It performs field-level detection and redaction and is designed to be deployed as a "filter" in front of data ingestion pipelines.

## Recommended Architectural Placement
1. **Primary Placement — API Gateway Plugin / Ingress Filter (Preferred)**
   - Deploy the detector as a plugin for the API Gateway (e.g., Envoy filter, Kong plugin, or an API Gateway Lambda integration).
   - Rationale: intercepts external/untrusted logs and request payloads before they enter internal networks. Minimizes blast radius and centralizes enforcement.
   - Latency: Operates on JSON payloads and simple regex/field checks — typical overhead < 2-5ms per request for small payloads. Scales horizontally.

2. **Secondary Placement — Sidecar Container (for microservices)**
   - Run as a sidecar process alongside critical services that ingest external data (DaemonSet for K8s workloads requiring cluster-wide enforcement).
   - Rationale: Enforces service-level policies and allows service-specific customization.
   - Latency: Slightly higher due to inter-process communication but still within acceptable bounds for near-real-time applications.

3. **Supplemental Layer — Message Broker Consumer (Stream Processor)**
   - Integrate into Kafka/stream consumers as a pre-processing stage to scrub PII before storing into long-term logs or data lakes.
   - Rationale: Protects persistent storage and analytic pipelines.

## Deployment Strategy
- **Containerization:** Provide a small Docker image that runs the detector as a single process exposing an HTTP endpoint and a CLI for batch processing (the provided script).
- **Kubernetes:** Deploy as:
  - An API Gateway plugin (Envoy filter) for ingress traffic
  - A DaemonSet to attach to nodes handling external traffic
  - Sidecar deployments for sensitive microservices
- **Autoscaling:** Use HPA (Horizontal Pod Autoscaler) based on CPU and request latency. For stream workloads, autoscale consumers per partition.
- **Observability:** Emit metrics (PII matches, redaction counts, latency) to Prometheus. Track false-positive rates via sampling and audit logs (redacted payloads hashed and stored separately for review).
- **Performance Tuning:** Use a compiled regex library and warm-start pools. For high throughput, compile to bytecode and consider a lightweight NER model optimized with ONNX if free-form text detection is necessary.
- **Fail-Open vs Fail-Close:** Default to **fail-open** for non-critical paths to avoid service disruption, but **fail-close** for ingestion to persistent storage where compliance is required.

## Integration and Security
- **Access Controls:** Only kube-system admins and security teams can update detection rules.
- **Rule Management:** Store regex and rule-config in a ConfigMap or centralized policy store (e.g., OPA). Support live reloads.
- **Testing:** Include staged rollout with canary testing, A/B validation, and synthetic PII injection tests.

## Cost and Latency Considerations
- Rule-based detection is inexpensive (CPU-light). Expected cost dominated by compute and logging.
- For ultra-low latency requirements (<1ms budget), prefer edge-level drop or simple header-based blocking and push advanced detection to async processors.

## Summary
Place the PII detector at the ingress/API Gateway layer as the first line of defense; complement with sidecars and stream processors to cover other ingestion points. This hybrid approach balances latency, scalability, and centralized policy control.
