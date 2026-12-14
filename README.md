# QuantumShield — Streamlit Web Prototype

This is a separate browser-based interface built around the QuantumShield backend source shared on 14 December 2026. The original Tkinter project is not modified; keep it separately as the desktop backup.

## Features
- File encryption and decryption using the existing backend
- ML-DSA-65 signature verification
- Algorithm information and security-feature explanations
- Manual `.qsafe` package tampering experiment
- Existing automated security validation suite
- Downloadable JSON and HTML assessment reports

## Local setup
Use a fresh virtual environment and a Python version compatible with the installed `pqcrypto` wheels.

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate
pip install -r requirements.txt
streamlit run streamlit_app.py
```

## Deploy to Streamlit Community Cloud
1. Create a new GitHub repository for this folder (do not include your desktop backup or private keys).
2. Push the contents of this folder to the repository root.
3. Sign in to https://share.streamlit.io/ with GitHub.
4. Choose **Create app**, select the repository and branch, and set `streamlit_app.py` as the entrypoint.
5. Deploy and check the application logs if dependency installation fails.

Official guide: https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app

## Important security limitations
- This is a student demonstration, not production-ready software or a formal security audit.
- Each browser session receives a separate temporary workspace and dynamically loaded backend module to reduce cross-session key-folder collisions.
- Streamlit Community Cloud storage is ephemeral. Session loss, app restart or redeployment can delete temporary keys; encrypted packages may then become unrecoverable.
- The current backend stores keys as ordinary files in its workspace and does not implement authenticated public-key distribution, protected long-term key storage, side-channel protection or multi-user identity management.
- Uploaded files are processed in the server workspace. Do not upload real confidential, medical, financial or regulated information.
- The backend reads complete files into memory; large uploads may exceed available memory.
- Do not commit private keys, user files, or generated encrypted packages to GitHub.

## Implementation note
The web interface uses the existing `file_encryption.py` operations and `security_validation.py` test suite. The HTML report is generated in the Streamlit interface from the current session's event log; it is a web-version report and not the unavailable original `report_generator.py` module.
