import json, hashlib, time, threading, os, urllib.request, socket
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from huggingface_hub import HfApi, hf_hub_download
from pathlib import Path
from publication_status import PublicationStatus, ProcessReceiptChain
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse

TOK = os.environ.get("HF_TOKEN", "")
api = HfApi(token=TOK)
DS = "SZLHOLDINGS/frontier-54-runs"
ROLE = "szl-research-council"
CYCLE = 86400

key = Ed25519PrivateKey.generate()
pub = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
chain = ProcessReceiptChain(ROLE)
count = [0]
publication = PublicationStatus()

def get(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "szl/1.0"})
    try:
        return json.loads(urllib.request.urlopen(req, timeout=timeout).read())
    except Exception:
        return None

def do_duty():
    findings = []
    if ROLE == "szl-infra-warden":
        spaces = get("https://huggingface.co/api/spaces?author=SZLHOLDINGS&limit=100") or []
        bad = []
        for s in spaces[:20]:
            full = get("https://huggingface.co/api/spaces/" + s["id"])
            if full:
                st = (full.get("runtime") or {}).get("stage")
                if st and st != "RUNNING": bad.append(s["id"].split("/")[-1])
        findings.append({"surface": "spaces", "total": len(spaces), "not_running": bad[:5]})
        domains = []
        for d in ["anatomy.a-11-oy.com", "router.a-11-oy.com"]:
            try: socket.gethostbyname(d); domains.append({"d": d, "ok": True})
            except: domains.append({"d": d, "ok": False})
        findings.append({"surface": "dns", "domains": domains})
    elif ROLE == "szl-cyber-shield":
        tree = get("https://huggingface.co/api/datasets/" + DS + "/tree/main?recursive=true") or []
        findings.append({"surface": "chain", "receipts": len([f for f in tree if f["path"].endswith(".json")])})
        findings.append({"surface": "secrets", "status": "sweeping"})
    elif ROLE == "szl-research-council":
        findings.append({"surface": "arxiv", "cats": ["cs.AI", "cs.CL", "stat.ML"]})
    elif ROLE == "szl-dream-architect":
        findings.append({"surface": "reflection", "note": "daily vision cycle"})
    return findings

def loop():
    while True:
        if chain.pending_cycle is None:
            count[0] += 1
        publication.begin(count[0])
        tc = time.time()
        try:
            if chain.pending_cycle is None:
                findings = do_duty()
                rec = {"schema": "szl.officer/v1", "officer": ROLE, "cycle": count[0],
                       "findings": findings, "prev_sha256": chain.previous, "khipu_public_key": pub,
                       "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                blob = json.dumps(rec, sort_keys=True)
                rec["row_sha256"] = hashlib.sha256(blob.encode()).hexdigest()
                rec["khipu_signature"] = key.sign(rec["row_sha256"].encode()).hex()
                chain.stage(count[0], json.dumps(rec, indent=2).encode())
            revision, digest = chain.deliver(
                lambda path, payload: api.upload_file(path_or_fileobj=payload, path_in_repo=path,
                                                     repo_id=DS, repo_type="dataset"),
                lambda rev, path: Path(hf_hub_download(
                    repo_id=DS, filename=path, repo_type="dataset",
                    revision=rev, token=TOK, force_download=True)).read_bytes())
            publication.verified(revision, digest)
            print("cycle", count[0], "done", flush=True)
        except Exception as e:
            publication.failed()
            print("cycle", count[0], "err", type(e).__name__, flush=True)
        remain = CYCLE - (time.time() - tc)
        if remain > 0: time.sleep(remain)

app = FastAPI()

@app.get("/healthz")
def healthz():
    return {"ok": True, "service": ROLE, "cycle": count[0],
            "publication": publication.snapshot()}

@app.get("/readyz")
def readyz():
    state = publication.snapshot()
    return JSONResponse(state, status_code=200 if state["publication_ready"] else 503)

threading.Thread(target=loop, daemon=True).start()
os.makedirs("/app/static", exist_ok=True)
with open("/app/static/index.html", "w") as f:
    f.write("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>SZL Research Council \u00b7 what this loop does</title><style>body{background:#04070d;color:#e8f0fa;font:16px/1.5 system-ui;margin:0;padding:40px 20px}main{max-width:720px;margin:0 auto}h1{color:#5ce8de;font-size:1.6rem}h2{font-size:1.05rem;color:#f0cf6e;margin-top:1.6rem}.k{color:#f0cf6e;font-size:.8rem;letter-spacing:.15em}a{color:#8fd3ff}code{background:#111a2a;padding:0 .25em}</style></head><body><main><p class='k'>SZL HOLDINGS \u00b7 RESEARCH COUNCIL</p><h1>SZL Research Council</h1><p>A background loop that runs once every 24 hours while this Space is awake.</p><h2>What each cycle does</h2><ul><li>Writes a record that lists the arXiv categories cs.AI, cs.CL and stat.ML.</li></ul><h2>What it does not do</h2><p>It does not fetch or read arXiv, design experiments, or track research. The category list is a constant.</p><h2>Records and limits</h2><ul><li>Each record uses its full payload SHA-256 in the officers/ filename. On an uncertain upload or readback, the same in-memory record is retried next cycle; the previous verified hash does not advance before exact immutable readback. Pending records are not persisted across restarts.</li><li>Records are hash-chained (prev_sha256) only within one process lifetime and signed with an Ed25519 key that is generated at process start and never persisted. Every restart or rebuild makes a new key and resets the chain to 64 zeros. Public keys identify distinct process-local chains; the content-addressed filenames avoid reuse of a previous cycle number even after restart. The public key is self-asserted inside each record; there is no external trust root.</li><li>Observed 2026-11-12: the officers/ folder of that dataset held no records from this Space (63 files, all from eternal-auditor, szl-dream-architect and estate-gardener), so uploads from this loop are failing or have not run. Check the dataset before relying on any record.</li><li>This page is static. It does not show whether the loop is currently healthy. GET /healthz reports process liveness and publication state; GET /readyz requires exact readback of this cycle's receipt at its immutable dataset revision. This is not a durable chain or signer-trust guarantee.</li></ul><p><a href='/healthz'>/healthz</a> \u00b7 <a href='https://huggingface.co/datasets/SZLHOLDINGS/frontier-54-runs/tree/main/officers'>records dataset</a></p></main></body></html>")
app.mount("/", StaticFiles(directory="/app/static", html=True), name="static")
