# AI Architecture

## Components

### 1. Feature Extraction Model (Local, Deterministic)
- Purpose: Convert raw signals into typed features.
- Inputs: page data, runtime events.
- Outputs: feature vector.
- Confidence: N/A (deterministic).
- Update: with extension updates.
- Fallback: safe defaults.
- Resources: negligible CPU/memory.
- Privacy: local only.

### 2. Detector Ensemble (Local Heuristics)
- Purpose: Run 10 specialized engines (reputation, phishing, scam, malware, privacy, breach, AI threat, crypto, browser monitor, download).
- Inputs: URL, features, context.
- Outputs: per-engine risk scores and findings.
- Confidence: per-engine, aggregated.
- Update: feed updates + extension updates.
- Fallback: cached intel, URL-only analysis.
- Resources: low CPU, <50 MB memory.
- Privacy: local only.

### 3. Consensus Layer (Local)
- Purpose: Combine engine outputs via weighted, non-linear escalation.
- Inputs: engine scores, findings.
- Outputs: combined risk, trust score, threat level.
- Confidence: calibrated by signal coverage.
- Fallback: if an engine fails, continue with the rest.

### 4. Confidence Calibrator (Local)
- Purpose: Adjust confidence based on observed signals.
- Inputs: page data presence, runtime events, domain info, live intel.
- Outputs: confidence 0-99, uncertain flag.
- Fallback: base confidence 62.

### 5. Explanation Generator (Local)
- Purpose: Produce evidence list, contributing signals, dimensions, recommended action.
- Inputs: findings, scores.
- Outputs: evidence[], dimensions, action.
- Fallback: generic explanation.

## Local vs Cloud

- All inference runs locally.
- Cloud feeds provide threat intelligence only, never model inference.
- No user page content is sent to the cloud.

## Update Strategy

- Extension updates via Chrome Web Store / enterprise policy.
- Threat feeds refresh on a schedule (default 12 hours).
- Models are versioned; rollback is supported by keeping previous extension version.
