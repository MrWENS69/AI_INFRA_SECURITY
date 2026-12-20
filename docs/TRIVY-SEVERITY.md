# Trivy Severity Thresholds

## Current Configuration

In `.github/workflows/trivy.yml`:

```yaml
severity: 'CRITICAL,HIGH'
exit-code: '0'
```

- Only Critical and High findings are reported.
- The job does not fail (exit-code 0).

## Options

### Report only (current)
```yaml
severity: 'CRITICAL,HIGH'
exit-code: '0'
```

### Enforce (fail the pipeline)
```yaml
severity: 'CRITICAL,HIGH'
exit-code: '1'
```

### Include Medium
```yaml
severity: 'CRITICAL,HIGH,MEDIUM'
exit-code: '0'   # or 1
```

### Ignore unfixed
Add:
```yaml
ignore-unfixed: true
```

## Recommendations

- Start with CRITICAL,HIGH and exit-code 0 while tuning.
- Move to exit-code 1 once false positives are under control.
- Keep Medium as informational or in a separate non-blocking job.
- Document exceptions in the repo when suppressing findings.

Severity thresholds are now explicit and easy to adjust.
