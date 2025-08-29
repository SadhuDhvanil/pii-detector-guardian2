#!/usr/bin/env python3
"""
PII Detector & Redactor
Filename: detector_full_Dhvanil_Sadhu.py
Usage: python3 detector_full_Dhvanil_Sadhu.py iscp_pii_dataset.csv

This script reads input CSV with columns: record_id, Data_json
Outputs: redacted_output_Dhvanil_Sadhu.csv with columns: record_id, redacted_data_json, is_pii

It also writes a deployment proposal markdown file: deployment_proposal_Dhvanil_Sadhu.md

Notes:
- Implements the challenge PII definitions (standalone, combinatorial, non-PII rules) with a hybrid rule-based approach.
- Designed to be a single-file runnable solution.
"""

import sys
import csv
import json
import re
from pathlib import Path

# -------------------------
# Configuration / filenames
# -------------------------
CANDIDATE_NAME = "Dhvanil_Sadhu"
OUTPUT_CSV = f"redacted_output_{CANDIDATE_NAME}.csv"
DEPLOY_MD = f"deployment_proposal_{CANDIDATE_NAME}.md"

# -------------------------
# Regex patterns
# -------------------------
RE_PHONE = re.compile(r"(?<!\d)(?:\+91[-\s]?|0)?(\d{10})(?!\d)")
RE_AADHAR = re.compile(r"(?<!\d)(\d{12})(?!\d)")
RE_PASSPORT = re.compile(r"\b([A-PR-WYa-pr-wy][0-9]{7})\b")  # common format: 1 letter + 7 digits (approx)
RE_EMAIL = re.compile(r"\b[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}\b")
RE_UPI = re.compile(r"\b[\w.+-]{1,64}@[\w.-]{1,64}\b")
RE_PIN = re.compile(r"(?<!\d)(\d{6})(?!\d)")  # Indian pin code
RE_IP = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b")

# -------------------------
# Helpers: masking functions
# -------------------------

def mask_phone(p):
    s = re.sub(r"\D", "", p or "")
    if len(s) != 10:
        # fallback: keep as redacted
        return "[REDACTED_PHONE]"
    return s[:2] + "X" * 6 + s[-2:]


def mask_aadhar(a):
    s = re.sub(r"\D", "", a or "")
    if len(s) != 12:
        return "[REDACTED_AADHAR]"
    return s[:4] + "X" * 4 + s[-4:]


def mask_passport(p):
    if not p:
        return "[REDACTED_PASSPORT]"
    # keep first char and last 2
    core = p
    if len(core) <= 3:
        return "[REDACTED_PASSPORT]"
    return core[0] + "X" * (len(core) - 3) + core[-2:]


def mask_email(e):
    if not e:
        return "[REDACTED_EMAIL]"
    parts = e.split("@")
    if len(parts) != 2:
        return "[REDACTED_EMAIL]"
    local, domain = parts
    if len(local) <= 2:
        local_masked = local[0] + "X" * (len(local) - 1)
    else:
        local_masked = local[:2] + "X" * (len(local) - 2)
    return local_masked + "@" + domain


def mask_upi(u):
    if not u:
        return "[REDACTED_UPI]"
    parts = u.split("@")
    if len(parts) != 2:
        return "[REDACTED_UPI]"
    user, bank = parts
    if len(user) <= 2:
        u_masked = user[0] + "X" * (len(user) - 1)
    else:
        u_masked = user[:2] + "X" * (len(user) - 2)
    return u_masked + "@" + bank


def mask_name(fullname):
    if not fullname or not isinstance(fullname, str):
        return fullname
    parts = fullname.strip().split()
    if len(parts) < 2:
        # single name - considered non-PII per rules; but if user asked to mask, mask conservatively
        part = parts[0]
        return part[0] + "X" * (len(part) - 1)
    masked_parts = []
    for p in parts:
        if len(p) == 1:
            masked_parts.append(p)
        else:
            masked_parts.append(p[0] + "X" * (len(p) - 1))
    return " ".join(masked_parts)


def mask_address(addr):
    if not addr:
        return "[REDACTED_ADDRESS]"
    return "[REDACTED_ADDRESS]"


def mask_ip(ip):
    # mask last octet(s)
    if not ip:
        return "[REDACTED_IP]"
    parts = ip.split('.')
    if len(parts) == 4:
        return '.'.join(parts[:2] + ['X', 'X'])
    return "[REDACTED_IP]"

# -------------------------
# PII detection logic
# -------------------------

def detect_and_redact(record_json):
    """
    record_json: dict representing Data_json
    Returns: redacted_json (dict), is_pii (bool)
    """
    # copy to avoid mutating original
    r = dict(record_json)

    standalone_found = False
    b_fields_found = set()

    # 1) Standalone PII checks
    # phone
    phone_val = r.get('phone') or r.get('contact') or r.get('mobile')
    if phone_val:
        # phone field may include separators
        m = RE_PHONE.search(str(phone_val))
        if m:
            standalone_found = True
            r['phone'] = mask_phone(m.group(1))
        else:
            # try numeric-only fallback
            s = re.sub(r"\D", "", str(phone_val))
            if len(s) == 10:
                standalone_found = True
                r['phone'] = mask_phone(s)

    # aadhar
    aadhar_val = r.get('aadhar')
    if aadhar_val:
        m = RE_AADHAR.search(str(aadhar_val))
        if m:
            standalone_found = True
            r['aadhar'] = mask_aadhar(m.group(1))

    # passport
    passport_val = r.get('passport')
    if passport_val:
        m = RE_PASSPORT.search(str(passport_val))
        if m:
            standalone_found = True
            r['passport'] = mask_passport(m.group(1))

    # upi
    upi_val = r.get('upi_id') or r.get('upi')
    if upi_val:
        m = RE_UPI.search(str(upi_val))
        if m:
            standalone_found = True
            r['upi_id'] = mask_upi(m.group(0))

    # If any standalone found -> is_pii True and we still redact combinatorial fields too

    # 2) Combinatorial PII checks (we need >=2 of these to be considered PII)
    # Name (full name with both first and last), email, physical address (address with pin), device/ip

    # name
    name_val = r.get('name')
    fname = r.get('first_name')
    lname = r.get('last_name')
    name_is_full = False
    if name_val and isinstance(name_val, str) and len(name_val.strip().split()) >= 2:
        name_is_full = True
        b_fields_found.add('name')
        r['name'] = mask_name(name_val)
    else:
        # combine first and last name fields
        if fname and lname:
            b_fields_found.add('name')
            r['first_name'] = mask_name(fname)
            r['last_name'] = mask_name(lname)

    # email
    email_val = r.get('email')
    if email_val:
        m = RE_EMAIL.search(str(email_val))
        if m:
            b_fields_found.add('email')
            r['email'] = mask_email(m.group(0))

    # address + pin
    address_val = r.get('address')
    pin_val = r.get('pin_code') or r.get('pin')
    address_is_full = False
    if address_val and pin_val:
        # if address string and pin present consider physical address
        # pin may be numeric; ensure 6-digit
        pin_match = RE_PIN.search(str(pin_val))
        if pin_match:
            address_is_full = True
            b_fields_found.add('address')
            r['address'] = mask_address(address_val)
            r['pin_code'] = pin_match.group(1)[:2] + 'XXXX'  # partially mask pin
    else:
        # sometimes pin present inside address
        if address_val and RE_PIN.search(str(address_val)):
            address_is_full = True
            b_fields_found.add('address')
            r['address'] = mask_address(address_val)

    # device / ip
    device_val = r.get('device_id')
    ip_val = r.get('ip_address')
    device_or_ip_found = False
    if device_val:
        # treat device id as combinatorial only (mask but don't alone mark record as PII)
        device_or_ip_found = True
        b_fields_found.add('device')
        r['device_id'] = '[REDACTED_DEVICE]'
    if ip_val:
        ipm = RE_IP.search(str(ip_val))
        if ipm:
            device_or_ip_found = True
            b_fields_found.add('device')
            r['ip_address'] = mask_ip(ipm.group(0))

    # email alone should NOT be PII unless combined
    # name alone (single part) should NOT be PII

    is_pii = False
    if standalone_found:
        is_pii = True
    else:
        # combinatorial: at least two different categories from (name, email, address, device)
        # b_fields_found already tracks categories
        if len(b_fields_found) >= 2:
            is_pii = True

    # Additional redactions for fields that look like PII but were not standard fields
    # We scan other string fields for phone / aadhar / passport / email / upi and redact in place
    for k, v in list(r.items()):
        if v is None:
            continue
        if isinstance(v, (int, float)):
            continue
        s = str(v)
        # redact any raw phone-like
        if RE_PHONE.search(s):
            r[k] = RE_PHONE.sub(lambda m: mask_phone(m.group(1)), s)
        if RE_AADHAR.search(s):
            r[k] = RE_AADHAR.sub(lambda m: mask_aadhar(m.group(1)), r[k])
        if RE_PASSPORT.search(s):
            r[k] = RE_PASSPORT.sub(lambda m: mask_passport(m.group(1)), r[k])
        if RE_EMAIL.search(s):
            r[k] = RE_EMAIL.sub(lambda m: mask_email(m.group(0)), r[k])
        if RE_UPI.search(s):
            r[k] = RE_UPI.sub(lambda m: mask_upi(m.group(0)), r[k])
        if RE_IP.search(s):
            r[k] = RE_IP.sub(lambda m: mask_ip(m.group(0)), r[k])

    return r, is_pii

# -------------------------
# CSV processing
# -------------------------

def process_csv(input_csv_path):
    input_path = Path(input_csv_path)
    if not input_path.exists():
        print(f"Input CSV not found: {input_csv_path}")
        sys.exit(1)

    with input_path.open(newline='', encoding='utf-8') as inf, open(OUTPUT_CSV, 'w', newline='', encoding='utf-8') as outf:
        reader = csv.DictReader(inf)
        fieldnames = ['record_id', 'redacted_data_json', 'is_pii']
        writer = csv.DictWriter(outf, fieldnames=fieldnames)
        writer.writeheader()

        for row in reader:
            record_id = row.get('record_id') or row.get('id')
            data_json_raw = row.get('Data_json') or row.get('data_json') or row.get('data')
            if data_json_raw is None:
                # skip or write empty
                writer.writerow({'record_id': record_id, 'redacted_data_json': '{}', 'is_pii': False})
                continue
            try:
                data_obj = json.loads(data_json_raw)
            except Exception:
                # if it's not valid JSON, attempt to treat as a simple string-containing object
                # write as-is but scan for PII in the text
                simple = {'raw': data_json_raw}
                redacted, is_pii = detect_and_redact(simple)
                writer.writerow({'record_id': record_id, 'redacted_data_json': json.dumps(redacted, ensure_ascii=False), 'is_pii': str(is_pii)})
                continue

            redacted_obj, is_pii = detect_and_redact(data_obj)
            writer.writerow({'record_id': record_id, 'redacted_data_json': json.dumps(redacted_obj, ensure_ascii=False), 'is_pii': str(is_pii)})

    print(f"Processed. Output written to: {OUTPUT_CSV}")
    # also write deployment proposal
    with open(DEPLOY_MD, 'w', encoding='utf-8') as md:
        md.write(DEPLOYMENT_PROPOSAL)
    print(f"Deployment proposal written to: {DEPLOY_MD}")

# -------------------------
# Deployment proposal (Markdown)
# -------------------------

DEPLOYMENT_PROPOSAL = f"""
# Deployment Proposal — Project Guardian 2.0

**Author:** {CANDIDATE_NAME.replace('_', ' ')}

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
"""

# -------------------------
# Main
# -------------------------

if __name__ == '__main__':
    if len(sys.argv) != 2:
        print("Usage: python3 detector_full_Dhvanil_Sadhu.py iscp_pii_dataset.csv")
        sys.exit(1)
    input_csv = sys.argv[1]
    process_csv(input_csv)

