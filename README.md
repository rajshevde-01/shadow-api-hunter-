# Shadow API Hunter

Shadow API Hunter is a security auditing tool designed to ingest application gateway logs (Nginx, HAProxy, CloudFront) to detect undocumented endpoints and sensitive data exposure.

## Features
- **Shadow Discovery**: Compares observed request paths against a provided OpenAPI/Swagger spec or a whitelist.
- **PII Leakage Detection**: Uses regex and Shannon entropy to identify PII (emails, tokens, credit cards) in query strings and headers.
- **Risk Scoring**: Ranks endpoints based on traffic volume and the sensitivity of data discovered.
- **Modular Parsers**: Supports JSON, Common Log Format (CLF), and custom regex-based log formats.

## Setup
1. `pip install -r requirements.txt`
2. Copy `config.example.yaml` to `config.yaml` and define your known routes.
3. Run the hunter: `python src/cli.py --logs access.log --config config.yaml`

## Usage Example
```bash
python src/cli.py --logs ./data/nginx.log --format json --output report.json
```