# AI Security Analyzer

AI Security Analyzer is a small Python project that generates synthetic web server logs, parses suspicious activity, sends the suspicious entries to Gemini for threat classification, and writes both a JSON report and firewall mitigation rules.

## What it does

The main pipeline in [main.py](main.py) performs four steps:

1. Generate realistic Apache-style access logs with normal traffic and simulated attacks.
2. Parse the log file and flag suspicious entries using heuristic rules.
3. Analyze the suspicious entries with Gemini to classify threats and assign severity.
4. Save a structured report and generate firewall rules based on the detected threats.

## Project layout

- [main.py](main.py): Orchestrates the full analysis workflow and writes outputs.
- [log_generator.py](log_generator.py): Creates synthetic access logs in Apache Combined Log Format.
- [log_parser.py](log_parser.py): Parses logs and flags suspicious requests.
- [threat_analyzer.py](threat_analyzer.py): Calls the Gemini API to classify threats.
- [firewall_rules.txt](firewall_rules.txt): Generated firewall and WAF rule output.
- [threat_report.json](threat_report.json): Generated JSON threat intelligence report.
- [.env.example](.env.example): Template for required environment variables.

## Requirements

- Python 3.10 or newer
- A Gemini API key

Python dependencies are listed in [requirements.txt](requirements.txt):

- `google-genai`
- `python-dotenv`

## Setup

1. Create and activate a virtual environment.
2. Install dependencies:

```bash
pip install -r requirements.txt
```

3. Copy [.env.example](.env.example) to `.env` and set your API key:

```env
API_KEY=your_api_key_here
```

## Run the analyzer

```bash
python main.py
```

When the script finishes, it prints a summary to the console and writes these generated files:

- `access.log`
- `threat_report.json`
- `firewall_rules.txt`

## Individual components

You can also run the modules directly for focused testing:

```bash
python log_generator.py
python log_parser.py
```

`threat_analyzer.py` is designed to be used through [main.py](main.py), because it expects suspicious entries from the parser and requires a valid Gemini API key.

## Notes

- The log generator produces both normal traffic and simulated attack traffic for testing.
- The parser is intentionally heuristic-driven, so it may flag only a subset of suspicious requests.
- Firewall rules are generated from the analyzed threat set and are written in a mix of iptables, ModSecurity, and Nginx-style snippets.

## Security

Do not commit your real `.env` file or API key to version control. Keep secrets local and use [.env.example](.env.example) as the template.