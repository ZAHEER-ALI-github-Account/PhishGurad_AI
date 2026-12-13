import { useEffect, useRef, useState } from "react";
import {
  Binary, CircleCheck, FileSearch, Fingerprint, FlaskConical, Info, ListChecks, Mail, OctagonX,
  ScanSearch, ShieldAlert, ShieldCheck, ShieldX, TriangleAlert, Upload,
} from "lucide-react";
import Card from "../components/Card.jsx";
import CopyButton from "../components/CopyButton.jsx";
import LabList from "../components/LabList.jsx";
import ModeToggle from "../components/ModeToggle.jsx";
import ResultPanel from "../components/ResultPanel.jsx";
import { LARGE_FILES_NOTE, LARGE_FILES_VIA_STORAGE, SCANNER_MAX_UPLOAD_MB, scannerApi } from "../services/api.js";
import { formatBytes } from "../utils/download.js";

const TABS = [
  { value: "file", label: "File scanner", icon: FileSearch },
  { value: "url", label: "URL & email", icon: Mail },
];

const VERDICT = {
  Clean: { tone: "good", Icon: ShieldCheck },
  Suspicious: { tone: "warning", Icon: ShieldAlert },
  Malicious: { tone: "critical", Icon: ShieldX },
};

const STATUS = {
  pass: { label: "Pass", tone: "good", Icon: CircleCheck },
  info: { label: "Note", tone: "info", Icon: Info },
  suspicious: { label: "Suspicious", tone: "warning", Icon: TriangleAlert },
  malicious: { label: "Malicious", tone: "critical", Icon: OctagonX },
};

// The EICAR antivirus test string as character codes. It is only ever assembled in memory, so no file
// containing it is written to disk (antivirus software would quarantine the file).
const EICAR_CODES = [
  88, 53, 79, 33, 80, 37, 64, 65, 80, 91, 52, 92, 80, 90, 88, 53, 52, 40, 80, 94, 41, 55, 67, 67, 41, 55, 125, 36,
  69, 73, 67, 65, 82, 45, 83, 84, 65, 78, 68, 65, 82, 68, 45, 65, 78, 84, 73, 86, 73, 82, 85, 83, 45, 84, 69, 83,
  84, 45, 70, 73, 76, 69, 33, 36, 72, 43, 72, 42,
];
const KNOWN_BAD_SAMPLE = "PhishGuard AI harmless known-bad sample for the Lab 09 hash check\n";

/** Only the headers of a Windows program ("MZ" … "PE\0\0") — it cannot run. */
function fakeProgramHeader() {
  const bytes = new Uint8Array(512);
  bytes.set([0x4d, 0x5a], 0);           // "MZ"
  bytes[0x3c] = 0x80;                   // offset of the PE header
  bytes.set([0x50, 0x45, 0, 0], 0x80);  // "PE\0\0"
  return bytes;
}

/** Harmless test files, built in the browser's memory. */
const DEMOS = [
  { id: "eicar", label: "EICAR test file", make: () => new File([String.fromCharCode(...EICAR_CODES)], "eicar.com") },
  { id: "hash", label: "Known-bad hash", make: () => new File([KNOWN_BAD_SAMPLE], "sample.txt", { type: "text/plain" }) },
  { id: "double", label: "invoice.pdf.exe",
    make: () => new File(["%PDF-1.7 harmless demo, not a real program\n"], "invoice.pdf.exe") },
  { id: "rtl", label: "Right-to-left trick", make: () => new File(["harmless demo\n"], "invoice\u202Efdp.exe") },
  { id: "disguised", label: "Program named .pdf", make: () => new File([fakeProgramHeader()], "report.pdf") },
  { id: "random", label: "Random data",
    make: () => new File([crypto.getRandomValues(new Uint8Array(64 * 1024))], "backup.dat") },
  { id: "clean", label: "Plain text",
    make: () => new File(["Meeting notes: Lab 09 covers antivirus and malware.\n"], "notes.txt", { type: "text/plain" }) },
];

// The scanner never answers 403 itself, so a 403 here means the upload was stopped on the way.
const BLOCKED_HINT =
  "Antivirus web protection blocks EICAR uploads on purpose and may then block this scanner's address for a "
  + "while — the file was not scanned.";

/** The scanner's checks, in the order the backend runs them (backend/app/labs/lab09_malware.py). */
const STEPS = [
  { id: "hash", label: "Known-bad hash list" },
  { id: "signature", label: "EICAR test signature" },
  { id: "extension", label: "Risky extension" },
  { id: "double_extension", label: "Double extension" },
  { id: "rtl_override", label: "Hidden right-to-left override" },
  { id: "disguised", label: "Program disguised as another type" },
  { id: "entropy", label: "Entropy (packed / encrypted)" },
];
const MIN_SEQUENCE_MS = 1400;
const reducedMotion = () => window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
const wait = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });

const INVISIBLE = /[\u200E\u200F\u061C\u202A-\u202E\u2066-\u2069]/g;

/** Show hidden text-direction characters, so this page never falls for the trick itself. */
const visibleName = (name) =>
  name.replace(INVISIBLE, (ch) => `[U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}]`);

function VerdictBanner({ result }) {
  const { tone } = VERDICT[result.verdict];
  const warnings = result.reasons.filter((r) => r.status !== "info").length;
  const total = result.checks.length;
  return (
    <div className={`scan-verdict ${tone}`} role="status" aria-live="polite" data-testid="scan-verdict">
      <span className="scan-flood" aria-hidden="true" />
      <span className="scan-verdict-kicker">Verdict · {total} checks</span>
      <strong className="scan-verdict-word">
        <span className="reveal"><span>{result.verdict}<span aria-hidden="true">.</span></span></span>
      </strong>
      <div className="scan-verdict-foot">
        <p>{result.summary}</p>
        <p className="scan-verdict-count">
          {warnings === 0 ? `No warnings from the ${total} checks.` : `${warnings} of ${total} checks raised a warning.`}
        </p>
      </div>
    </div>
  );
}

/**
 * The scan as it happens: the real checks stream in while the request is in flight, then each line
 * resolves to the status the server returned. No status is shown before the server has answered.
 */
function ScanSequence({ file, result, error }) {
  const byId = Object.fromEntries((result?.checks ?? []).map((c) => [c.id, c]));
  const done = Boolean(result);
  return (
    <section className={`scan-sequence ${done ? "done" : ""} ${error ? "failed" : ""}`} aria-label="Scan progress"
             aria-busy={!done && !error}>
      <div className="seq-head">
        <span>Scanning</span>
        <code className="break">{file ? visibleName(file.name) : ""}</code>
        <span>{file ? formatBytes(file.size) : ""}</span>
      </div>
      <ol className="seq-steps">
        <li className={`seq-step ${done ? "pass" : "run"}`} style={{ "--i": 0 }}>
          <span className="seq-n">00</span><span className="seq-label">Read bytes in memory · SHA-256 + MD5</span>
          <span className="seq-state">{done ? "Done" : error ? "—" : "Working"}</span>
        </li>
        {STEPS.map((step, i) => {
          const check = byId[step.id];
          const state = check ? check.status : error ? "skipped" : "queued";
          return (
            <li key={step.id} className={`seq-step ${state}`} style={{ "--i": i + 1 }}>
              <span className="seq-n">{String(i + 1).padStart(2, "0")}</span>
              <span className="seq-label">{check?.label ?? step.label}</span>
              <span className="seq-state">{check ? STATUS[check.status].label : error ? "—" : "Checking"}</span>
            </li>
          );
        })}
      </ol>
      <p className="sr-only" aria-live="polite">{done ? "Scan complete." : error ? "" : "Scanning…"}</p>
    </section>
  );
}

function CheckItem({ check }) {
  const { label, tone, Icon } = STATUS[check.status];
  return (
    <li className={`check-item ${tone}`}>
      <Icon size={16} aria-hidden="true" className="check-icon" />
      <strong>{check.label}</strong>
      <span className={`status-tag ${tone}`}>{label}</span>
      <p>{check.detail}</p>
    </li>
  );
}

function EntropyMeter({ value, threshold, size }) {
  const percent = (v) => `${(v / 8) * 100}%`;
  return (
    <div className="entropy" data-testid="entropy">
      <div className="entropy-head">
        <span>Shannon entropy</span>
        <strong>{value.toFixed(2)} <span className="muted">bits / byte</span></strong>
      </div>
      <div className="entropy-marker-label">
        <span style={{ left: percent(threshold) }}>threshold {threshold}</span>
      </div>
      <div className="entropy-track" role="meter" aria-label="Entropy in bits per byte"
           aria-valuemin={0} aria-valuemax={8} aria-valuenow={Number(value.toFixed(2))}>
        <div className="entropy-fill" style={{ width: percent(value) }} />
        <div className="entropy-threshold" style={{ left: percent(threshold) }} />
      </div>
      <div className="entropy-scale" aria-hidden="true">
        <span>0 · predictable</span>
        <span>4 · text</span>
        <span>8 · random</span>
      </div>
      {size < 1024 && <p className="field-help">Files under 1 KB are too small to judge by entropy.</p>}
    </div>
  );
}

function FileFacts({ result }) {
  return (
    <dl className="kv scan-facts">
      <div className="kv-row"><dt>File name</dt><dd><code className="break">{result.file_name}</code></dd></div>
      {result.apparent_name && (
        <div className="kv-row"><dt>Shown on screen as</dt><dd><code className="break">{result.apparent_name}</code></dd></div>
      )}
      <div className="kv-row"><dt>Real extension</dt><dd>{result.extension || "none"}</dd></div>
      <div className="kv-row"><dt>Detected type</dt><dd>{result.detected_type}</dd></div>
      <div className="kv-row"><dt>Size</dt><dd>{formatBytes(result.size)} ({result.size.toLocaleString()} bytes)</dd></div>
      <div className="kv-row">
        <dt>SHA-256</dt>
        <dd className="hash-line"><code className="break" data-testid="scan-sha256">{result.sha256}</code>
          <CopyButton text={result.sha256} /></dd>
      </div>
      <div className="kv-row">
        <dt>MD5</dt>
        <dd className="hash-line"><code className="break">{result.md5}</code> <CopyButton text={result.md5} /></dd>
      </div>
    </dl>
  );
}

function ScanResult({ result }) {
  const passed = result.checks.filter((c) => c.status === "pass");
  return (
    <div className={`scan-result tone-${VERDICT[result.verdict].tone}`}>
      <VerdictBanner result={result} />
      {result.apparent_name && (
        <div className="callout callout-warn" role="note">
          <TriangleAlert size={18} aria-hidden="true" />
          <p><strong>Name trick:</strong> on screen this file looks like <code>{result.apparent_name}</code>, but its
            real name ends in <code>{result.extension || "(none)"}</code>.</p>
        </div>
      )}
      <div className="scan-findings">
        {result.reasons.length > 0 && (
          <section>
            <h3 className="col-head"><span>Why</span><span>{result.reasons.length} finding{result.reasons.length === 1 ? "" : "s"}</span></h3>
            <ul className="check-list" data-testid="scan-reasons">
              {result.reasons.map((check) => <CheckItem key={check.id} check={check} />)}
            </ul>
          </section>
        )}
        {passed.length > 0 && (
          <section>
            <h3 className="col-head"><span>Passed</span><span>{passed.length} of {result.checks.length}</span></h3>
            <ul className="check-list" data-testid="scan-passed">
              {passed.map((check) => <CheckItem key={check.id} check={check} />)}
            </ul>
          </section>
        )}
      </div>

      <div className="two-col">
        <Card eyebrow="Fingerprint" title="File facts" icon={Fingerprint}>
          <FileFacts result={result} />
        </Card>
        <Card eyebrow="Entropy" title="Packed or encrypted?" icon={Binary}>
          <EntropyMeter value={result.entropy} threshold={result.entropy_threshold} size={result.size} />
          <p className="muted small">
            Above {result.entropy_threshold} the bytes look random. Malware is often packed or encrypted to hide from
            signature scanners — but ZIP, PNG, JPEG and MP4 are compressed and look random too, so high entropy is a
            warning sign at most, never proof.
          </p>
        </Card>
      </div>
    </div>
  );
}

function FileScanPanel() {
  const [file, setFile] = useState(null);
  const [demo, setDemo] = useState(null);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const input = useRef(null);
  const latest = useRef(0);
  const sequence = useRef(null);
  const [scanned, setScanned] = useState(null);   // the file the sequence is showing

  // Bring the sequence into view when a scan starts (the samples sit above it on small screens).
  useEffect(() => {
    if (loading) sequence.current?.scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth", block: "start" });
  }, [loading]);

  async function scan(chosen) {
    if (!chosen) return;
    const request = ++latest.current;   // ignore answers to older scans
    setScanned(chosen);
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const [body] = await Promise.all([scannerApi.scanFile(chosen), wait(reducedMotion() ? 0 : MIN_SEQUENCE_MS)]);
      if (request === latest.current) setResult(body);
    } catch (err) {
      if (request === latest.current) setError(err.status === 403 ? `${err.message} ${BLOCKED_HINT}` : err.message);
    } finally {
      if (request === latest.current) setLoading(false);
    }
  }

  function chooseFile(chosen) {
    setFile(chosen);
    setDemo(null);
    setResult(null);
    setError(null);
    scan(chosen);
  }

  function chooseDemo(item) {
    if (input.current) input.current.value = "";
    const made = item.make();
    setFile(made);
    setDemo(item.id);
    scan(made);
  }

  return (
    <>
      <section className="scan-bench" aria-label="Scan a file">
        <form className="form scan-intake" onSubmit={(e) => { e.preventDefault(); scan(file); }}>
          <label className="dropzone">
            <span className="dropzone-n" aria-hidden="true">01</span>
            <span className="dropzone-text">
              <strong>Choose a file to scan</strong>
              <span className="field-label">Any file, up to {SCANNER_MAX_UPLOAD_MB} MB</span>
            </span>
            <Upload size={28} className="dropzone-icon" aria-hidden="true" />
            <input ref={input} type="file" onChange={(e) => chooseFile(e.target.files[0] ?? null)}
                   aria-label="File to scan" />
          </label>
          {file && (
            <p className="field-help selected-line" data-testid="selected-file">
              Selected: <code className="break">{visibleName(file.name)}</code> · {formatBytes(file.size)}
              {demo && " · test file built in your browser"}
            </p>
          )}
          <div className="callout callout-ok" role="note">
            <ShieldCheck size={18} aria-hidden="true" />
            {LARGE_FILES_VIA_STORAGE ? (
              <p>Files are scanned <strong>in memory</strong> and never run; {LARGE_FILES_NOTE}. Only the file's
                SHA-256 and the verdict are recorded.</p>
            ) : (
              <p>Files are scanned <strong>in memory only</strong> — never saved and never run. Only the file's SHA-256
                and the verdict are recorded.</p>
            )}
          </div>
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={!file || loading}>
              <ScanSearch size={16} aria-hidden="true" /> {result ? "Scan again" : "Scan file"}
            </button>
          </div>
        </form>

        <div className="scan-demos">
          <h3 className="col-head"><span><FlaskConical size={12} aria-hidden="true" /> Harmless samples</span><span>Try a test file</span></h3>
          <div className="specimens" role="group" aria-label="Test files">
            {DEMOS.map((item, i) => (
              <button key={item.id} type="button" className={`specimen ${demo === item.id ? "active" : ""}`}
                      aria-pressed={demo === item.id} onClick={() => chooseDemo(item)}>
                <span className="specimen-n" aria-hidden="true">{String.fromCharCode(65 + i)}</span>
                <span className="specimen-label">{item.label}</span>
                <ScanSearch size={14} aria-hidden="true" className="specimen-go" />
              </button>
            ))}
          </div>
          <p className="field-help">
            The EICAR file is the antivirus industry's standard test file: harmless, but every scanner reports it
            as malware. If your own antivirus warns about it, that is the point of the file.
          </p>
        </div>
      </section>

      <div ref={sequence} className="scan-stage">
        {(loading || result) && <ScanSequence file={scanned} result={loading ? null : result} error={null} />}
        <ResultPanel error={error} />
        {result && !loading && <ScanResult result={result} />}
      </div>

      <Card eyebrow="How it works" title="What the scanner checks" icon={ListChecks}>
        <ol className="how-list">
          <li><strong>Known-bad hash</strong> — the SHA-256 / MD5 is looked up in a list of known malware. Changing one
            byte changes the hash, so attackers repack their files; the other checks exist for that.</li>
          <li><strong>Signature</strong> — the bytes are searched for a known pattern (here, the EICAR test string).</li>
          <li><strong>Risky extension</strong> — .exe .bat .cmd .scr .js .vbs .ps1 and similar run code when opened.</li>
          <li><strong>Double extension</strong> — <code>invoice.pdf.exe</code> shows as “invoice.pdf” when Windows
            hides known extensions.</li>
          <li><strong>Right-to-left override</strong> — the invisible character U+202E makes <code>invoice[U+202E]fdp.exe</code> display
            as “invoiceexe.pdf”.</li>
          <li><strong>Disguised program</strong> — the content is a program (MZ/PE or ELF header) behind another name.</li>
          <li><strong>Entropy</strong> — above 7.2 bits per byte the content may be packed or encrypted.</li>
        </ol>
        <p className="muted small">
          <strong>Malicious</strong> needs proof (a hash or signature match). Warning signs give <strong>Suspicious</strong>.
          Clean means these checks found nothing — real antivirus also watches what a program does and checks cloud
          reputation. Archives are not unpacked.
        </p>
      </Card>
    </>
  );
}

/** AI Threat Scanner: file scanner (Lab 09). URL and e-mail scanning arrive in Phase 12. */
export default function ThreatScanner() {
  const [tab, setTab] = useState("file");

  return (
    <div className="page scanner-page">
      <header className="page-header">
        <div className="running-head">
          <span className="kicker">Section 02 · Detect</span>
          <span className="kicker">Labs 09–10</span>
        </div>
        <h1 className="page-title"><span className="reveal"><span>AI Threat Scanner</span></span></h1>
        <p className="page-standfirst">Scan files for malware signs, and URLs and emails for phishing.</p>
      </header>

      <ModeToggle value={tab} onChange={setTab} options={TABS} label="Scanner" />

      {tab === "file" ? (
        <FileScanPanel />
      ) : (
        <section className="empty-card forthcoming">
          <span className="forthcoming-word" aria-hidden="true">Soon<span className="acc">.</span></span>
          <div>
            <span className="eyebrow">Lab 10 · Coming in Phase 12</span>
            <h3>URL &amp; e-mail scanning</h3>
            <p>The machine-learning phishing detector for URLs and e-mails (Lab 10) is built in Phase 12 of docs/BUILD.md.</p>
          </div>
        </section>
      )}

      <h2 className="section-heading">Labs in this section</h2>
      <LabList section="AI Threat Scanner" />
    </div>
  );
}
