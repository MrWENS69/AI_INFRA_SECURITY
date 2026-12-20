# Database Security - All Types

Comprehensive coverage of security risks, misconfigurations and attack paths across all major database categories.

## Relational Databases

- PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, Aurora
- Public exposure (0.0.0.0/0, public endpoints)
- Weak or missing authentication / MFA
- Overly permissive users and roles
- Unencrypted connections or data at rest
- SQL injection surfaces
- Backup exposure
- Privilege escalation via stored procedures or extensions

## NoSQL Databases

- MongoDB, DynamoDB, Cosmos DB, Cassandra, Couchbase
- Public endpoints or missing network isolation
- Weak authentication or no auth
- Overly broad IAM / access policies
- Unencrypted data
- Injection variants (NoSQL injection)
- Exposed management interfaces

## Key-Value / Cache

- Redis, Memcached, ElastiCache, Azure Cache
- Unauthenticated access
- Public exposure
- Missing encryption
- Dangerous commands enabled
- Persistence and backup risks

## Graph Databases

- Neo4j, Amazon Neptune, Azure Cosmos DB Gremlin
- Public endpoints
- Weak auth
- Cypher / Gremlin injection
- Overly permissive access

## Time-Series Databases

- InfluxDB, TimescaleDB, Amazon Timestream, Prometheus
- Public exposure
- Weak authentication
- Data exfiltration paths
- Unencrypted storage

## Search & Analytics

- Elasticsearch / OpenSearch, Solr, BigQuery, Redshift, Snowflake
- Public clusters or buckets
- Missing authentication
- Overly broad access
- Sensitive data exposure
- Injection and query abuse

## Vector Databases (AI-related)

- Pinecone, Weaviate, Milvus, Qdrant, Chroma, pgvector
- Public endpoints
- Weak or missing API keys
- Data leakage of embeddings / sensitive content
- Overly permissive access from AI services
- Lack of network isolation

## Common Cross-Cutting Risks

- Public accessibility
- Missing or weak encryption (in transit and at rest)
- Overly permissive network rules and IAM
- Secrets in connection strings or configs
- Unmonitored access and missing audit logs
- Unpatched versions
- Backup and snapshot exposure
- Privilege escalation paths

## Controls and Coverage

- Prowler checks for cloud-managed databases
- Cloud Custodian policies to block public access and enforce encryption
- Network policies and private endpoints
- Agents that scan for exposed DB endpoints and test authentication
- Fuzzing of query interfaces (where applicable, lab only)
- Continuous verification of encryption and access

All database types must be inventoried, scanned and protected. Public exposure and weak access control are high-priority findings.
