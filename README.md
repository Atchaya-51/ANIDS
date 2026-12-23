
# ANIDS – Adaptive Network Intrusion Detection System

A defensive, educational network-anomaly analysis project built with Flask, SQLite, Pandas and Isolation Forest.

## Included
- Account registration, secure password hashing, login/logout and admin/analyst roles.
- CSV, XLSX, JSON, PCAP and PCAPNG upload. PCAP processing extracts packet metadata only.
- Numeric/network-feature recognition and Isolation Forest anomaly scoring.
- Basic explainability through ranked standardized feature deviations.
- CSV result export and PDF scan summary.
- Analyst feedback log (review queue; feedback does **not** automatically retrain).
- Model-version history for each analysis.
- Optional local metadata agent that sends events to the hosted app.
- Responsive dark SOC-style dashboard and health endpoint.

## Requirements
Python 3.10–3.12 recommended. Install a compatible Npcap/packet-capture environment only if you need to run the optional local agent. Run the agent only on a network you own or are explicitly authorized to monitor.

## Run on Windows (CMD)
1. Extract the ZIP.
2. Open CMD inside the extracted `ANIDS_Final` folder.
3. Run:
   ```cmd
   python -m venv venv
   venv\Scripts\activate
   pip install -r requirements.txt
   python app.py
   ```
4. Open `http://127.0.0.1:5000`.

First-run administrator:
- Username: `admin`
- Password: `ChangeMe123!`

Immediately create your own analyst account, then change/remove the bootstrap admin credentials before any public deployment. The starter bootstrap account is only there to make first setup possible. Registration creates Analyst accounts; only an administrator can promote another account.

## Live metadata agent (optional)
The hosted website cannot directly access a private computer's LAN. For authorized lab use only:
1. Set a long random `ANIDS_AGENT_TOKEN` environment variable on the Flask server.
2. On the local machine, install dependencies and set:
   - `ANIDS_SERVER=https://your-deployed-site`
   - `ANIDS_AGENT_TOKEN=the-same-secret`
   - optional `ANIDS_INTERFACE` to a permitted interface.
3. Run `python agent.py` with appropriate OS permissions.
The agent sends packet metadata only (timestamp, IP endpoints, ports, protocol, packet length). It does not save payload contents. Do not monitor networks without permission.

## Render deployment
- Push the project to GitHub.
- Create a Render Web Service from the repository.
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app`
- Add environment variables `SECRET_KEY` (long random value) and `ANIDS_AGENT_TOKEN` (long random value).
- Persistent SQLite storage is not guaranteed on ephemeral hosting. Attach a persistent disk and store the DB under it, or migrate to a managed database before relying on accounts/history in production.
- Keep uploads/reports private and configure retention/cleanup before public use.

## Important technical scope and limitations
- Isolation Forest is unsupervised; a flagged record is an unusual data point, **not proof of an intrusion**.
- The contamination setting is the expected outlier proportion, not a measured accuracy score.
- The current model-version table records analysis configurations; it does not provide full model binary rollback.
- Analyst feedback is stored for later review and is not automatically used to retrain.
- Feature deviation ranking is a lightweight explanation aid, not SHAP or causal attribution.
- Threat-intelligence enrichment, robust concept-drift alarms, true streaming flow aggregation, automatic adaptive retraining, multi-tenant isolation and production-grade model registry are not implemented in this build.
- The optional local agent forwards metadata events; it does not run the anomaly model on a continuous stream.
- PCAP/PCAPNG support requires Scapy and is limited to IPv4 packet metadata.

## Suggested demonstration dataset
`sample_network_flows.csv` is included. Use Analyze Dataset to upload it.
