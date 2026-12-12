# API and tool catalogue

Open-source software does not make every third-party API it integrates free or unlimited. Verify exact release licence, dependencies, provider quotas and terms before production use.

## Local-first candidates

| Category | Tool | Licence | Core local use needs paid key? | Upstream |
|---|---|---|---|---|
| Username | Maigret | MIT | No | https://github.com/soxoj/maigret |
| Username | Sherlock | MIT | No | https://github.com/sherlock-project/sherlock |
| Domain | Amass | Apache-2.0 | No for local/passive basics | https://github.com/owasp-amass/amass |
| Domain | Subfinder | MIT | No for local/passive basics | https://github.com/projectdiscovery/subfinder |
| DNS | DNSrecon | GPL-2.0 | No | https://github.com/darkoperator/dnsrecon |
| Metadata | ExifTool | GPL/Artistic | No | https://exiftool.org/ |
| File rules | YARA | BSD-3-Clause | No | https://github.com/VirusTotal/yara |
| Office files | oletools | BSD | No | https://github.com/decalage2/oletools |
| CTI | MISP | AGPL-3.0 | No, self-host | https://github.com/MISP/MISP |
| Evidence | ArchiveBox | AGPL-3.0 | No, self-host | https://github.com/ArchiveBox/ArchiveBox |

## Built-in no-key sources
- System DNS resolver
- Public RDAP registry endpoints (respect service policies)
- Low-volume public profile URL checks
- Local email syntax validation only

## Optional providers
| Provider | Purpose | Environment variable | Notes |
|---|---|---|---|
| OpenRouter | LLM inference | OPENROUTER_API_KEY | Model/provider prices and free quotas vary |
| Google Gemini | LLM inference | GEMINI_API_KEY | Free-tier eligibility and quotas change |
| Tavily | Search enrichment | TAVILY_API_KEY | Free-tier quota and terms change |

## Free API discovery directories
- https://github.com/public-apis/public-apis
- https://github.com/ripienaar/free-for-dev
- https://github.com/nejib1/Free-LLM
- https://github.com/devanasolver/awesome-free-llm-apis

These are directories, not shared API-key pools. Obtain credentials from the provider directly. Never use leaked or shared keys.
