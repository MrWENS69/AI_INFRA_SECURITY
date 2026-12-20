# Semgrep Custom Rule Syntax

Practical guide to writing effective custom Semgrep rules.

## Basic Structure

```yaml
rules:
  - id: unique-rule-id
    message: Human-readable description of the issue
    severity: ERROR | WARNING | INFO
    languages: [python, javascript, yaml, terraform, ...]
    patterns:
      - pattern: |
          dangerous_function(...)
```

## Key Pattern Operators

- `pattern`: Exact or metavariable match
- `pattern-either`: OR of several patterns
- `pattern-inside`: Must be inside a larger construct
- `pattern-not`: Exclude certain matches
- `pattern-not-inside`: Exclude if inside something
- `metavariable-regex`: Constrain metavariables with regex
- `focus-metavariable`: Report only on a specific metavariable

## Examples

### Simple function call
```yaml
- id: use-of-eval
  patterns:
    - pattern: eval(...)
  message: Avoid eval
  languages: [python, javascript]
  severity: ERROR
```

### With metavariable
```yaml
- id: sql-injection-risk
  patterns:
    - pattern: cursor.execute($QUERY)
    - metavariable-regex:
        metavariable: $QUERY
        regex: .*\+.*
  message: Possible SQL injection via string concatenation
  languages: [python]
  severity: ERROR
```

### YAML / Kubernetes
```yaml
- id: privileged-true
  patterns:
    - pattern-inside: |
        containers:
          ...
    - pattern: |
        privileged: true
  message: Privileged container
  languages: [yaml]
  severity: ERROR
```

### Terraform
```yaml
- id: public-acl
  patterns:
    - pattern: |
        acl = "public-read"
  message: Public ACL detected
  languages: [terraform]
  severity: ERROR
```

## Tips

- Test rules in the Semgrep Playground or with `semgrep --test`
- Prefer precise patterns to reduce false positives
- Use `pattern-not` to suppress known safe cases
- Version rules in Git alongside the code
- Agents can generate candidate rules from new vulnerability patterns

Mastering the pattern language allows highly targeted, low-noise custom detections.
