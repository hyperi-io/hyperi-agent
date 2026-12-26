# MITRE ATT&CK data

One small file for looking up an ATT&CK technique, made in hyperi-agent for the edge integrations.

| File | Holds |
|---|---|
| `attack.json` | The Enterprise version, tactics, techniques and retired ids |
| `LICENSE-MITRE.txt` | MITRE's licence, which every copy needs beside it |
| `pin.json` | MITRE's release and commit, and the hash of each file |

`scripts/attack.py` in hyperi-agent makes them from [MITRE's release](https://github.com/mitre-attack/attack-stix-data). Never edit them. An integration copies the first two with the [event rules](../rules/README.md#copying-to-another-repo) and never changes its copy.

## Using it

- A rule holds a technique id and nothing else. The name, the tactics and the current id come from here.
- An id under `retired` keeps working. Its `now` is the current id, or `null` when MITRE gave no replacement.
- MITRE keeps retired ids in its releases, so a host with old rules still gets the current id. The update pull request names any that go missing.
- A technique can have several tactics, and an event can match several techniques.
- A label says an event is relevant to a technique. It is not a detection.

## The label

The fields are ECS's, so a parent and its sub-technique go in different places.

```json
{
  "threat": {
    "framework": "MITRE ATT&CK",
    "technique": {
      "id": ["T1053"],
      "name": ["Scheduled Task/Job"],
      "subtechnique": { "id": ["T1053.003"], "name": ["Cron"] }
    },
    "tactic": {
      "id": ["TA0002", "TA0003", "TA0004"],
      "name": ["Execution", "Persistence", "Privilege Escalation"]
    }
  }
}
```

An id appears once in its list. The names follow the ids one for one, so a name can repeat: `T1087.001` and `T1136.001` are both "Local Account".

## Testing your rules

What a test in the repo that holds the rules checks:

- An id that is in neither `techniques` nor `retired` fails.
- A retired id with no `now` fails.
- A retired id with a `now` passes, and the test lists it.

## A new ATT&CK version

A weekly job in hyperi-agent opens a pull request when MITRE releases one. It lists the ids that were retired, renamed or moved to another tactic, and the new ones. Merging it updates this folder, and each integration then copies it. Which rules should cover a new technique is a person's decision.
