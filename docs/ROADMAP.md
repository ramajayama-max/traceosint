# Roadmap

## MVP
- [x] Case workspace and evidence ledger
- [x] No-key passive domain, IP, username and email-format checks
- [x] Evidence SHA-256 digests and JSON export
- [x] Tool/API catalogue and deployment files

## Next
- [ ] Authentication, roles and per-case authorization
- [ ] PostgreSQL and durable object storage
- [ ] Background queue and isolated local-tool workers
- [ ] Signed chain-of-custody manifests
- [ ] Evidence-backed graph relationships
- [ ] Optional LLM analysis citing evidence IDs and alternatives
- [ ] Local agent for Maigret, Sherlock, ExifTool and YARA
- [ ] MISP, STIX 2.1 and TheHive adapters
- [ ] Dependency scanning and rate-limit monitoring

## Safety gates
- [ ] Worker egress allowlists and private-network blocking
- [ ] Provider quotas and kill switches
- [ ] No password collection or unauthorized scanning
- [ ] Separate observed facts, leads and AI hypotheses
