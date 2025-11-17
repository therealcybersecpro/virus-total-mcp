import azure.functions as func
import json
import requests
import os
from dataclasses import dataclass

app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)

# VirusTotal API key (set this in Azure Function config)
VT_API_KEY = os.getenv("VT_API_KEY")
headers = {"x-apikey": VT_API_KEY}

@dataclass
class ToolProperty:
    propertyName: str
    propertyType: str
    description: str

# Define tool properties using ToolProperty dataclass, then convert to dicts
tool_properties_url_scan_objects = [
    ToolProperty(propertyName="url", propertyType="string", description="The URL to scan")
]
tool_properties_ip_report_objects = [
    ToolProperty(propertyName="ip", propertyType="string", description="The IP address to query")
]
tool_properties_domain_report_objects = [
    ToolProperty(propertyName="domain", propertyType="string", description="The domain to query")
]
tool_properties_file_report_objects = [
    ToolProperty(propertyName="hash", propertyType="string", description="The file hash (sha256) to lookup")
]

# Convert to JSON strings (required by Azure Functions)
tool_properties_url_scan = json.dumps([prop.__dict__ for prop in tool_properties_url_scan_objects])
tool_properties_ip_report = json.dumps([prop.__dict__ for prop in tool_properties_ip_report_objects])
tool_properties_domain_report = json.dumps([prop.__dict__ for prop in tool_properties_domain_report_objects])
tool_properties_file_report = json.dumps([prop.__dict__ for prop in tool_properties_file_report_objects])
tool_properties_listtools = json.dumps([])



@app.mcp_tool_trigger(arg_name="context",
                     tool_name="url_scan",
                     description="Scan a URL with VirusTotal",
                     tool_properties=tool_properties_url_scan,
                     )
def url_scan(context) -> str:
    # Extract URL argument from context
    content = json.loads(context)
    url = content["arguments"]["url"]
    # Submit URL to VirusTotal for scanning
    data = {"url": url}
    resp = requests.post("https://www.virustotal.com/api/v3/urls", headers=headers, data=data)
    analysis_id = resp.json()["data"]["id"]
    # Retrieve the analysis results (simple polling example)
    analysis = requests.get(f"https://www.virustotal.com/api/v3/analyses/{analysis_id}", headers=headers).json()
    # Return the full analysis JSON as a string
    return json.dumps(analysis)

@app.mcp_tool_trigger(arg_name="context",
                     tool_name="ip_report",
                     description="Retrieve VirusTotal report for an IP address",
                     tool_properties=tool_properties_ip_report)
def ip_report(context) -> str:
    content = json.loads(context)
    ip = content["arguments"]["ip"]
    resp = requests.get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}", headers=headers)
    return resp.text  # JSON string of IP report

@app.mcp_tool_trigger(arg_name="context",
                     tool_name="domain_report",
                     description="Retrieve VirusTotal report for a domain",
                     tool_properties=tool_properties_domain_report 
                     )
def domain_report(context) -> str:
    content = json.loads(context)
    domain = content["arguments"]["domain"]
    resp = requests.get(f"https://www.virustotal.com/api/v3/domains/{domain}", headers=headers)
    return resp.text  # JSON string of Domain report

@app.mcp_tool_trigger(arg_name="context",
                     tool_name="file_report",
                     description="Retrieve VirusTotal report for a file hash",
                     tool_properties=tool_properties_file_report)
def file_report(context) -> str:
    content = json.loads(context)
    file_hash = content["arguments"]["hash"]
    resp = requests.get(f"https://www.virustotal.com/api/v3/files/{file_hash}", headers=headers)
    return resp.text  # JSON string of File report

@app.mcp_tool_trigger(arg_name="context",
                     tool_name="listtools",
                     description="List all available VirusTotal tools",
                     tool_properties=tool_properties_listtools)
def listtools(context) -> str:
    """List all available tools in this MCP server"""
    tools = [
        {
            "name": "url_scan",
            "description": "Scan a URL with VirusTotal",
            "parameters": ["url"]
        },
        {
            "name": "ip_report",
            "description": "Retrieve VirusTotal report for an IP address",
            "parameters": ["ip"]
        },
        {
            "name": "domain_report",
            "description": "Retrieve VirusTotal report for a domain",
            "parameters": ["domain"]
        },
        {
            "name": "file_report",
            "description": "Retrieve VirusTotal report for a file hash",
            "parameters": ["hash"]
        },
        {
            "name": "listtools",
            "description": "List all available VirusTotal tools",
            "parameters": []
        }
    ]
    return json.dumps({"tools": tools, "count": len(tools)})

