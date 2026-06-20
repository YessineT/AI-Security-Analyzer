import os
import json
import time

from dotenv import load_dotenv
from google import genai
from google.genai import types

load_dotenv()  # Load environment variables from .env file

THREAT_SCHEMA = {
    "type": "object",
    "properties": {
        "threats": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "log_entry": {"type": "string"},
                    "attack_type": {"type": "string"},
                    "mitre_technique_id": {"type": "string"},
                    "mitre_technique_name": {"type": "string"},
                    "severity": {"type": "integer"},
                    "confidence": {"type": "number"},
                    "remediation": {"type": "string"}
                },
                "required": [
                    "log_entry", "attack_type", "mitre_technique_id",
                    "mitre_technique_name", "severity", "confidence",
                    "remediation"
                ]
            }
        }
    },
    "required": ["threats"]
}

SYSTEM_INSTRUCTION = """You are a senior SOC (Security Operations Center) analyst 
with expertise in threat detection and the MITRE ATT&CK framework.

Analyze the following suspicious web server log entries and classify each threat.

For each entry, provide:
- attack_type: The category of attack (SQL Injection, Brute Force, Directory Traversal, or Other)
- mitre_technique_id: The MITRE ATT&CK technique ID (T1190 for Exploit Public-Facing Application which covers SQL injection and directory traversal, T1110 for Brute Force)
- mitre_technique_name: The full technique name
- severity: A score from 1-10 (10 being critical)
- confidence: Your confidence level from 0.0 to 1.0
- remediation: A specific, actionable remediation step

Be precise and technical in your analysis."""


def create_client():
    """Create a Gemini API client."""
    api_key = os.environ.get("API_KEY")
    if not api_key:
        raise ValueError(
            "API_KEY environment variable is not set. "
            "Get your key at https://aistudio.google.com/apikey"
        )
    return genai.Client(api_key=api_key)

def analyze_batch(client, entries, batch_num, total_batches):
    """Analyze a batch of suspicious log entries using Gemini."""
    log_text = "\n".join(
        f"Entry {i+1}: [{e['ip']}] {e['method']} {e['path']} "
        f"(Status: {e['status']}, Reasons: {e.get('suspicious_reasons', [])})"
        for i, e in enumerate(entries)
    )
    
    prompt = f"Analyze these {len(entries)} suspicious log entries:\n\n{log_text}"
    
    max_retries = 3
    for attempt in range(max_retries):
        try:
            response = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt,
                config=types.GenerateContentConfig(
                    system_instruction=SYSTEM_INSTRUCTION,
                    response_mime_type="application/json",
                    response_json_schema=THREAT_SCHEMA,
                    temperature=0.2,
                )
            )
            
            result = json.loads(response.text)
            print(
                f"  Batch {batch_num}/{total_batches}: "
                f"Analyzed {len(entries)} entries, "
                f"found {len(result.get('threats', []))} threats"
            )
            return result.get("threats", [])
        
        except Exception as e:
            error_msg = str(e)
            # Trigger a retry for BOTH Rate Limits (429) and Temporary Server Spikes (503)
            if ("429" in error_msg or "503" in error_msg) and attempt < max_retries - 1:
                wait_time = 2 ** (attempt + 1)
                print(
                    f"  API busy ({error_msg.split(':')[0] if ':' in error_msg else 'Error'}). "
                    f"Waiting {wait_time}s before retry (Attempt {attempt + 1}/{max_retries})..."
                )
                time.sleep(wait_time)
            else:
                print(f"  Error analyzing batch {batch_num}: {e}")
                return []
    
    return []

def analyze_threats(suspicious_entries, batch_size=10):
    """Analyze all suspicious entries in batches."""
    client = create_client()
    all_threats = []
    
    batches = [
        suspicious_entries[i:i + batch_size]
        for i in range(0, len(suspicious_entries), batch_size)
    ]
    
    total_batches = len(batches)
    print(f"\nAnalyzing {len(suspicious_entries)} suspicious entries "
          f"in {total_batches} batch(es)...")
    
    for i, batch in enumerate(batches, 1):
        threats = analyze_batch(client, batch, i, total_batches)
        all_threats.extend(threats)
        
        # Small delay between batches to respect rate limits
        if i < total_batches:
            time.sleep(1)
    
    return all_threats