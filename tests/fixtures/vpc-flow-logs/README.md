# VPC Flow Logs

No record here was written from memory. The three files are the example records of AWS's page "Flow log record
examples", as published, with two changes: the public addresses of the page are written as documentation addresses
(198.51.100.0/24), and the spaces of a line are single.

- `aws-default-format.log`: the default format. SSH accepted, RDP refused, an interval with no traffic (NODATA),
  one whose records were skipped (SKIPDATA), ICMP in and its refused answer, IPv6.
- `aws-tcp-flags.log`: a custom format with `tcp-flags`, its first line naming the fields. A client outside the
  network opens connections to port 5001 of an instance (SYN, 2) and the instance answers (SYN-ACK, 18).
- `aws-flow-direction.log`: a custom format with `flow-direction`. An instance opens a connection to port 80 of a
  public service; the first record is the way back in.

The tests build the cases of an AI service from these records by changing the port (5001 to the port of a model
server) and the addresses: records in the documented shape, not records of a network. No live account was
available.
