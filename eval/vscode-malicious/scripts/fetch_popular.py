"""Write buckthorn/vsx_popular.py: the top 1,000 VS Code Marketplace extensions
by installs (publisher, name, display name), for the look-alike checks.
Usage: python3 -I fetch_popular.py OUT_PY, then ruff format OUT_PY."""

import datetime
import json
import sys
import urllib.request

URL = "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery"
rows = []
for page in range(1, 11):
    query = {
        "filters": [
            {
                # Visual Studio Code extensions, not unpublished ones, by installs.
                "criteria": [
                    {"filterType": 8, "value": "Microsoft.VisualStudio.Code"},
                    {"filterType": 12, "value": "4096"},
                ],
                "pageNumber": page,
                "pageSize": 100,
                "sortBy": 4,
                "sortOrder": 0,
            }
        ],
        "flags": 0x102,
    }
    request = urllib.request.Request(
        URL,
        data=json.dumps(query).encode(),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json;api-version=7.2-preview.1",
        },
    )
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310
        for e in json.load(response)["results"][0]["extensions"]:
            rows.append((e["publisher"]["publisherName"], e["extensionName"], e["displayName"]))
day = datetime.date.today().isoformat()
with open(sys.argv[1], "w") as out:
    out.write(f'"""The top {len(rows)} VS Code Marketplace extensions by installs on {day}:\n')
    out.write("(publisher, name, display name). Written by\n")
    out.write('eval/vscode-malicious/scripts/fetch_popular.py; do not edit."""\n\n')
    out.write("# ruff: noqa: E501\n\n")
    out.write("POPULAR = (\n")
    for row in rows:
        # Double-quoted with every non-ASCII character escaped, so no character
        # hides and ruff format leaves it as written.
        out.write(f"    ({', '.join(json.dumps(value) for value in row)}),\n")
    out.write(")\n")
print(len(rows))
