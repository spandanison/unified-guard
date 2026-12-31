# Engineering Goals

## Detection Accuracy

- Phishing detection precision >= 95%, recall >= 90%.
- False-positive rate <= 2% on top 1000 legitimate sites.
- False-negative rate <= 5% on known phishing test sets.

## Performance

- Page analysis latency <= 200 ms on mid-range hardware.
- CPU usage <= 5% during analysis, idle <= 1%.
- Memory <= 50 MB resident per browser instance.
- Scalable to 50+ open tabs without UI lag.

## Resilience

- Core protection works offline using cached intel.
- Cloud outage does not block page loads.
- Any single engine failure does not crash the pipeline.

## Privacy

- No page content leaves the device without consent.
- Password checks use k-anonymity only.

## Governance

- Model updates are signed and versioned.
- Rollback to previous model version on failure.
- Tamper detection on extension files via validation script.
- Telemetry is opt-in and aggregated only.
