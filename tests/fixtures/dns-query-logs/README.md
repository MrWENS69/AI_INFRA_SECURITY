# DNS query logs

No record here was written from memory.

- `aws-example.json`: the example record of AWS's page "Route 53 VPC Resolver query log example", as published
  (a query DNS Firewall blocked), with one change: the address of the host that asked, a public address in the
  page, is written as a private one (`10.0.64.102`), which is also what such a host has.

The tests build the other cases from this record, by changing the name asked, the time, the instance and the
firewall fields: records in the documented shape, not records of a network. No live account was available.

## Google Cloud and Azure: built from the documented fields

Neither vendor publishes an example record of these logs as text, so these two files are **not** vendor examples
and are not records of a network. Each was built from the vendor's table of fields, with made-up values:

- `gcp-entry.json`: a Cloud DNS log entry. The field names are those of Google's page "Use logging and monitoring"
  ("View record format fields": `queryName`, `sourceIP`, `sourceNetwork`, `vmInstanceName`, `vmProjectId`...), in a
  Cloud Logging entry (`logName`, `resource`, `timestamp`, `jsonPayload`, as the LogEntry reference writes them)
  whose resource type is `dns_query`. That page does not say that the fields are under `jsonPayload`: the reader
  takes them there or beside the entry's own fields, and a test covers both.
- `azure-row.json`: a row of the `DNSQueryLogs` table of Azure Monitor. The column names are those of Microsoft's
  reference of that table (`TimeGenerated`, `QueryName`, `SourceIpAddress`, `VirtualNetworkId`,
  `ResolverPolicyRuleAction`...); the address is the one of Microsoft's own example query.

What this means: the two readers are checked against the documented names, not against a real export. A real
export that differs from the documentation would not be recognised, which the reader says (unrecognised format)
instead of guessing.
