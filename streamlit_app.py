from __future__ import annotations
import contextlib, hashlib, html, importlib.util, io, json, os, shutil, subprocess, sys, tempfile, time
from datetime import datetime
from pathlib import Path
import streamlit as st

APP_DIR = Path(__file__).resolve().parent
BACKEND_SOURCE = APP_DIR / "file_encryption.py"
VALIDATION_SOURCE = APP_DIR / "security_validation.py"

st.set_page_config(page_title="QuantumShield | PQC File Protection", page_icon="🛡️", layout="wide")

# Each browser session gets its own backend module and workspace. This avoids sharing
# the backend's mutable KEY_FOLDER global between Streamlit sessions.
def init_session():
    if "qs_workspace" not in st.session_state:
        workspace = Path(tempfile.mkdtemp(prefix="quantumshield_session_"))
        shutil.copy2(BACKEND_SOURCE, workspace / "file_encryption.py")
        shutil.copy2(VALIDATION_SOURCE, workspace / "security_validation.py")
        module_name = f"qs_backend_{os.urandom(8).hex()}"
        spec = importlib.util.spec_from_file_location(module_name, workspace / "file_encryption.py")
        backend = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = backend
        assert spec and spec.loader
        spec.loader.exec_module(backend)
        backend.set_key_folder(workspace / "keys")
        st.session_state.qs_workspace = str(workspace)
        st.session_state.qs_backend_name = module_name
        st.session_state.qs_events = []
        st.session_state.qs_tamper = []
        st.session_state.qs_validation = None
    return Path(st.session_state.qs_workspace), sys.modules[st.session_state.qs_backend_name]

workspace, backend = init_session()

def log_event(operation, status, detail):
    st.session_state.qs_events.append({"time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                      "operation": operation, "status": status, "detail": str(detail)})

def save_upload(upload, target=None):
    name = Path(upload.name).name
    path = target or (workspace / name)
    path.write_bytes(upload.getvalue())
    return path

def run_backend(label, fn, *args):
    output = io.StringIO()
    try:
        with contextlib.redirect_stdout(output):
            result = fn(*args)
        detail = str(result)
        log_event(label, "Success", detail)
        return True, detail, output.getvalue()
    except Exception as exc:
        detail = f"{type(exc).__name__}: {exc}"
        log_event(label, "Failed", detail)
        return False, detail, output.getvalue()

def download_file(path: Path, label: str):
    if path.exists():
        st.download_button(label, data=path.read_bytes(), file_name=path.name,
                           mime="application/octet-stream", key=f"dl_{label}_{path.name}")

def render_header():
    st.title("🛡️ QuantumShield")
    st.caption("Post-quantum file protection · Tampering experiments · Security validation")
    st.markdown("""<style>
    .block-container{padding-top:1.6rem;max-width:1250px}
    [data-testid="stSidebar"]{background:#0d1728}
    div[data-testid="stMetric"]{background:rgba(70,110,160,.10);padding:12px;border-radius:12px}
    </style>""", unsafe_allow_html=True)

render_header()
with st.sidebar:
    st.markdown("## QUANTUMSHIELD")
    st.caption("Post-Quantum Security Prototype")
    page = st.radio("NAVIGATION", ["Overview", "File Protection", "Algorithm Information", "Security Features", "Tampering Lab", "Security Validation", "Assessment Report"], label_visibility="collapsed")
    st.divider()
    st.caption("Session workspace is isolated for this browser session. Temporary files are not durable cloud storage.")

if page == "Overview":
    st.subheader("A practical demonstration of post-quantum file protection")
    st.write("QuantumShield combines post-quantum key establishment and signatures with authenticated symmetric file encryption. It is an educational prototype, not a certified or production-ready security product.")
    cols = st.columns(4)
    for c, title, sub in zip(cols, ["ML-KEM-768", "HKDF-SHA-256", "AES-256-GCM", "ML-DSA-65"], ["Shared-secret establishment", "Encryption-key derivation", "Authenticated file encryption", "Digital signatures"]):
        c.metric(title, "Enabled")
        c.caption(sub)
    st.markdown("### Workflow")
    st.info("Generate keys → Select a file → ML-KEM establishes a shared secret → HKDF derives an AES key → AES-GCM encrypts and authenticates → ML-DSA signs the package → Verify and decrypt when needed.")
    st.markdown("### Quick start")
    st.write("1. Open **File Protection** and generate keys.  2. Upload a file and encrypt it.  3. Download the `.qsafe` package.  4. Verify or decrypt the package using the same session's keys.")
    st.warning("For this demo, keys are held in a temporary per-session workspace. A server restart or session loss can make previously created packages impossible to decrypt. Do not upload confidential files.")

elif page == "File Protection":
    st.subheader("File Protection")
    a,b = st.columns([1,2])
    with a:
        if st.button("Generate / Replace Key Pairs", type="primary", use_container_width=True):
            ok, msg, trace = run_backend("Key generation", backend.op_keygen)
            (st.success if ok else st.error)(msg)
            if trace: st.code(trace)
        keys_ready = backend.keys_exist()
        st.write("Key status:", "🟢 Ready" if keys_ready else "🟠 Not generated")
        st.caption("Generating new keys replaces this session's previous key set. Old packages will no longer verify/decrypt with the new keys.")
    with b:
        st.markdown("#### Encrypt a file")
        upload = st.file_uploader("Choose an original file", key="encrypt_upload")
        if st.button("Encrypt & Sign", disabled=(upload is None or not keys_ready), use_container_width=True):
            source = save_upload(upload)
            ok,msg,trace = run_backend("Encryption", backend.op_encrypt, source)
            (st.success if ok else st.error)(msg)
            if trace: st.code(trace)
            package = source.with_name(source.stem + ".qsafe")
            if ok: download_file(package, "Download encrypted .qsafe package")
    st.divider()
    st.markdown("#### Verify or decrypt a QuantumShield package")
    package_upload = st.file_uploader("Upload a .qsafe package", type=["qsafe"], key="decrypt_upload")
    if package_upload:
        package_path = save_upload(package_upload)
        c1,c2 = st.columns(2)
        with c1:
            if st.button("Verify Signature", disabled=not keys_ready, use_container_width=True):
                ok,msg,trace = run_backend("Signature verification", backend.op_verify, package_path)
                (st.success if ok else st.error)(msg)
                if trace: st.code(trace)
        with c2:
            if st.button("Decrypt File", disabled=not keys_ready, use_container_width=True):
                ok,msg,trace = run_backend("Decryption", backend.op_decrypt, package_path)
                (st.success if ok else st.error)(msg)
                if trace: st.code(trace)
                if ok:
                    parts = backend.parse_package(package_path.read_bytes())
                    ext = backend.safe_extension(parts["ext"])
                    recovered = package_path.with_name(package_path.stem + "_decrypted" + ext)
                    download_file(recovered, "Download recovered file")

elif page == "Algorithm Information":
    st.subheader("Cryptographic components")
    data = [
        ("ML-KEM-768", "Post-quantum key-encapsulation mechanism", "Establishes a shared secret between the encapsulating and decapsulating sides. It does not directly encrypt the file."),
        ("HKDF-SHA-256", "Key derivation function", "Derives key material from the shared secret and salt for use by the symmetric encryption step."),
        ("AES-256-GCM", "Authenticated symmetric encryption", "Encrypts the file data and checks integrity/authenticity of the encrypted data using an authentication tag."),
        ("ML-DSA-65", "Post-quantum digital signature", "Signs the encrypted package and allows verification against the corresponding public verification key."),
    ]
    for name,kind,desc in data:
        with st.expander(f"{name} — {kind}", expanded=True): st.write(desc)
    st.info("The algorithms have distinct roles: ML-KEM establishes a shared secret, HKDF derives a key, AES-GCM encrypts the file, and ML-DSA signs the package.")

elif page == "Security Features":
    st.subheader("Security features and scope")
    st.markdown("- Post-quantum shared-secret establishment using ML-KEM-768.\n- HKDF-SHA-256 key derivation.\n- AES-256-GCM authenticated encryption.\n- ML-DSA-65 package signatures.\n- Signature verification before decryption.\n- AES-GCM authentication before plaintext recovery.\n- Manual package tampering experiments.\n- Automated positive and negative validation cases.")
    st.warning("Limitations: this prototype does not authenticate public-key distribution, provide a production key-management system, defend against endpoint malware or side-channel attacks, or constitute an independent security audit. The current file backend reads complete files into memory.")

elif page == "Tampering Lab":
    st.subheader("Manual Tampering Lab")
    st.write("Upload a `.qsafe` package, choose a package region, and flip one byte in a separate modified copy. The original upload is not overwritten.")
    tamper_upload = st.file_uploader("Choose encrypted package", type=["qsafe"], key="tamper_upload")
    if tamper_upload:
        raw = tamper_upload.getvalue()
        try:
            parsed = backend.parse_package(raw)
            regions = parsed["regions"]
            names = [r[0] for r in regions]
            selected = st.selectbox("Package region", names)
            chosen = next(r for r in regions if r[0] == selected)
            start,end = chosen[1],chosen[2]
            st.caption(f"Selected region size: {end-start:,} bytes")
            if end <= start: st.error("Selected region is empty.")
            elif st.button("Modify one byte and analyse", type="primary"):
                changed = bytearray(raw)
                changed[start] ^= 1
                modified = bytes(changed)
                comparison = backend.compare_packages(raw, modified, regions)
                st.session_state.qs_tamper.append({"time":datetime.now().isoformat(timespec="seconds"),"region":selected,"changed_bytes":comparison["changed_bytes"],"checks":comparison["modified"]})
                st.metric("Bytes changed", comparison["changed_bytes"])
                for check_name,(passed,detail) in comparison["modified"].items():
                    if passed is None: st.info(f"{check_name}: {detail}")
                    elif passed: st.success(f"{check_name}: {detail}")
                    else: st.error(f"{check_name}: {detail}")
                st.download_button("Download modified test package", modified, file_name="tampered_copy.qsafe", mime="application/octet-stream")
                log_event("Tampering experiment", "Completed", f"Modified {selected}; {comparison['changed_bytes']} byte changed.")
        except Exception as exc:
            st.error(f"Could not parse this package: {exc}")
    if st.session_state.qs_tamper:
        st.markdown("#### This session's tampering history")
        st.dataframe(st.session_state.qs_tamper, use_container_width=True)

elif page == "Security Validation":
    st.subheader("Automated Security Validation")
    st.write("Runs the project's existing validation suite in a separate subprocess. Its tests use temporary files and temporary keys, leaving this session's keys and uploaded files untouched.")
    if st.button("Run all validation tests", type="primary"):
        with st.spinner("Running cryptographic validation checks…"):
            try:
                proc = subprocess.run([sys.executable, str(workspace/"security_validation.py")], cwd=str(workspace), capture_output=True, text=True, timeout=240)
                lines = [line for line in proc.stdout.splitlines() if line.strip()]
                payload = json.loads(lines[-1]) if lines else None
                if not isinstance(payload,dict) or "results" not in payload: raise ValueError("Validation output did not contain the expected JSON results.")
                st.session_state.qs_validation = payload
                log_event("Security validation", "Completed", f"{payload.get('passed',0)} / {payload.get('total',0)} checks passed.")
                if proc.stderr: st.caption("Diagnostic output is available below.")
                if proc.returncode != 0: st.warning(f"Validation process returned code {proc.returncode}; inspect individual results.")
            except Exception as exc:
                log_event("Security validation", "Failed", str(exc))
                st.error(f"Validation could not be completed: {exc}")
    result = st.session_state.qs_validation
    if result:
        total = result.get("total",len(result.get("results",[])))
        passed = result.get("passed",sum(bool(x.get("passed")) for x in result.get("results",[])))
        c1,c2,c3 = st.columns(3); c1.metric("Passed",passed); c2.metric("Total",total); c3.metric("Failed",total-passed)
        st.dataframe(result.get("results",[]), use_container_width=True, hide_index=True)
        st.download_button("Download validation JSON", json.dumps(result,indent=2), file_name="QuantumShield_Validation_Results.json", mime="application/json")
    else:
        st.info("No validation run has been recorded in this browser session yet.")

elif page == "Assessment Report":
    st.subheader("Security Assessment Report")
    events = st.session_state.qs_events
    validation = st.session_state.qs_validation
    tamper = st.session_state.qs_tamper
    c1,c2,c3 = st.columns(3); c1.metric("Operations logged",len(events)); c2.metric("Tampering experiments",len(tamper)); c3.metric("Validation checks",validation.get("total",0) if validation else 0)
    if events: st.dataframe(events, use_container_width=True, hide_index=True)
    else: st.info("Run an operation to populate the session log.")
    report = {
        "project":"QuantumShield – Post-Quantum File Protection Prototype",
        "generated":datetime.now().isoformat(timespec="seconds"),
        "scope":"Educational prototype; not a formal security audit or production certification.",
        "algorithms":{"key_establishment":"ML-KEM-768","key_derivation":"HKDF-SHA-256","authenticated_encryption":"AES-256-GCM","digital_signature":"ML-DSA-65"},
        "events":events,"tampering_history":tamper,"validation":validation,
        "limitations":["Private keys are session-local temporary files in this demo.","Public-key distribution is not authenticated.","No independent security audit or side-channel assessment has been performed.","Large files are read fully into memory.","Cloud session workspaces are temporary and may be lost on restart."]
    }
    report_json = json.dumps(report,indent=2)
    st.download_button("Download assessment report (JSON)",report_json,file_name="QuantumShield_Assessment_Report.json",mime="application/json")
    rows = "".join(f"<tr><td>{html.escape(str(e['time']))}</td><td>{html.escape(str(e['operation']))}</td><td>{html.escape(str(e['status']))}</td><td>{html.escape(str(e['detail']))}</td></tr>" for e in events)
    html_report = f"""<!doctype html><html><head><meta charset='utf-8'><title>QuantumShield Assessment</title><style>body{{font:15px Arial;max-width:1000px;margin:40px auto;padding:0 20px;color:#1d2939}}h1{{color:#173b5e}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccd5df;padding:8px;text-align:left}}th{{background:#173b5e;color:white}}.note{{background:#f1f5f9;padding:12px;border-radius:8px}}</style></head><body><h1>QuantumShield Security Assessment</h1><p>Generated: {html.escape(report['generated'])}</p><div class='note'>{html.escape(report['scope'])}</div><h2>Cryptographic design</h2><ul><li>ML-KEM-768 — key establishment</li><li>HKDF-SHA-256 — key derivation</li><li>AES-256-GCM — authenticated encryption</li><li>ML-DSA-65 — digital signatures</li></ul><h2>Operation timeline</h2><table><tr><th>Time</th><th>Operation</th><th>Status</th><th>Details</th></tr>{rows}</table><h2>Validation</h2><pre>{html.escape(json.dumps(validation,indent=2) if validation else 'No validation run recorded.')}</pre><h2>Limitations</h2><ul>{''.join('<li>'+html.escape(x)+'</li>' for x in report['limitations'])}</ul></body></html>"""
    st.download_button("Download HTML assessment report",html_report,file_name="QuantumShield_Assessment_Report.html",mime="text/html")

st.divider()
st.caption("QuantumShield is an educational research prototype. Do not use it to protect real confidential or regulated data.")
