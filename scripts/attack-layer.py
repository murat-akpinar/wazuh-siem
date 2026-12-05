#!/usr/bin/env python3
"""MITRE ATT&CK Navigator layer of the project rules (manager/etc/rules/*.xml):
    python3 scripts/attack-layer.py > config/attack-layer.json
Open it at https://mitre-attack.github.io/attack-navigator/ (Open Existing Layer -> Upload;
runs in the browser). Score = number of our rules per technique, comment = the rule IDs.
Stock Wazuh rules (sshd, sudo, auditd, FIM...) are not counted: the gaps shown are gaps in
what this project adds."""
import glob
import json
import os
import re

root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
rules = {}
for f in sorted(glob.glob(os.path.join(root, "manager/etc/rules/*.xml"))):
    for m in re.finditer(r'<rule id="(\d+)"[^>]*>.*?</rule>', open(f).read(), re.S):
        for t in re.findall(r"<id>(T\d{4}(?:\.\d{3})?)</id>", m.group(0)):
            rules.setdefault(t, []).append(m.group(1))

print(json.dumps({
    "name": "Wazuh project rules (1199xx)",
    "versions": {"layer": "4.5", "navigator": "5.1"},
    "domain": "enterprise-attack",
    "description": "Techniques covered by the project's own rules; stock Wazuh rules not included",
    "techniques": [{"techniqueID": t, "score": len(ids), "comment": ", ".join(ids),
                    "enabled": True, "showSubtechniques": True} for t, ids in sorted(rules.items())],
    "gradient": {"colors": ["#c6e2ff", "#1f6fd1"], "minValue": 0, "maxValue": 5},
    "hideDisabled": False,
}, indent=1))
