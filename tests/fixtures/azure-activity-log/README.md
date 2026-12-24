# Azure Activity log

No entry here was written from memory. The two files are the examples of Microsoft's page "Azure Activity Log
event schema", as published, with these changes:

- `microsoft-example-rest.json`: the Administrative event in the form of the REST API, of the Azure CLI and of the
  portal (a network security group written). The claims of the caller's token, which hold a person's name and
  identifiers, are removed; the caller is written as an `example.com` address.
- `microsoft-example-exported.json`: the same kind of event in the form sent to a storage account or an event hub
  (`{"records": [...]}`, a support ticket written). The caller's public address is written as a documentation
  address (198.51.100.0/24); of the claims, the names and the personal identifiers are removed and the caller's
  name is written as an `example.com` address.

Neither is about an AI account: Microsoft publishes no example for one. The tests build those cases from these two
entries by changing the operation and the resource to the ones of Microsoft's list of operations for
`Microsoft.CognitiveServices/accounts`: entries in the documented shape, not entries of a subscription. No live
subscription was available.
