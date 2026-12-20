# Prowler Custom Checks

Place custom Prowler checks here.

## Structure

```
prowler/
├── custom_checks/
│   ├── aws/
│   ├── azure/
│   ├── gcp/
│   └── kubernetes/
└── config/
```

See official Prowler documentation for writing custom checks.

High-priority areas for custom checks:
- AI services isolation
- Vector database exposure
- GitHub / CI/CD secret leakage
- Advanced IAM privilege escalation paths
