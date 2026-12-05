# incidenttier

IncidentTier - set the priority of a security incident

Paste an escalated alert. IncidentTier scores asset criticality, indicators, privileged accounts, data exposure and containment, sets the incident tier (P1 to P4) and drafts the customer notice.

An analyst who confirms an incident owns the decisions: how serious it is, when to tell the customer and when to escalate. IncidentTier applies a transparent scoring rule to the facts of an escalated alert (how critical the asset is, which indicators are present, whether a privileged account is involved, what data is exposed, whether containment is complete), sets the tier, says whether to pull in the practice lead, and drafts the customer notice with only the facts established so far. Runs in your browser.

## Run it

Open `index.html` in a browser. No build step, no server, no dependencies.

## Test it

```
node test.js
```
