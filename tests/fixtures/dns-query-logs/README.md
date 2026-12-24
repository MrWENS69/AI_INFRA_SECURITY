# DNS query logs

No record here was written from memory.

- `aws-example.json`: the example record of AWS's page "Route 53 VPC Resolver query log example", as published
  (a query DNS Firewall blocked), with one change: the address of the host that asked, a public address in the
  page, is written as a private one (`10.0.64.102`), which is also what such a host has.

The tests build the other cases from this record, by changing the name asked, the time, the instance and the
firewall fields: records in the documented shape, not records of a network. No live account was available.
