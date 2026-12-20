# Scanning Docker Images with Trivy

## Local Scan

```bash
trivy image --severity CRITICAL,HIGH your-image:tag
```

## In GitHub Actions (example)

After building an image:

```yaml
- name: Build image
  run: docker build -t myapp:${{ github.sha }} .

- name: Scan image with Trivy
  uses: aquasecurity/trivy-action@master
  with:
    image-ref: 'myapp:${{ github.sha }}'
    format: 'json'
    output: 'trivy-image-results.json'
    severity: 'CRITICAL,HIGH'
    exit-code: '1'
```

## Best Practices

- Scan every image before pushing to a registry
- Fail the pipeline on Critical/High
- Use minimal base images
- Pin versions
- Store results as artifacts for the agents
- Optionally generate SBOM (`--format cyclonedx`)

## Integration with the Platform

- Image scan results are normalized like other findings
- Vulnerability Agent correlates them with running workloads
- Remediation Agent can propose base image updates or patches

Docker image scanning is a required step before any image reaches production.
