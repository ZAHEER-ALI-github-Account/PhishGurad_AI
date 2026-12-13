import { useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { LogIn, LogOut, ShieldCheck, UserPlus } from "lucide-react";
import ModeToggle from "../components/ModeToggle.jsx";
import PasswordInput from "../components/PasswordInput.jsx";
import ResultPanel from "../components/ResultPanel.jsx";
import { useAuth } from "../auth/AuthContext.jsx";

const MODES = [
  { value: "signin", label: "Sign in", icon: LogIn },
  { value: "register", label: "Create account", icon: UserPlus },
];

/** Sign in or create an account (Lab 03). */
export default function Login() {
  const { user, signIn, signOut, register } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = location.state?.from ?? "/crypto/vault";

  const [mode, setMode] = useState("signin");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  if (user) {
    return (
      <div className="page auth-page">
        <div className="auth-spread">
          <div className="auth-copy">
            <span className="kicker">Account · Lab 03</span>
            <h1 className="auth-title"><span className="reveal"><span>Signed in as {user.username}</span></span></h1>
            <p className="page-standfirst">Your session lasts 30 minutes and ends when you close this tab.</p>
          </div>
          <div className="auth-panel">
            <ShieldCheck size={28} className="auth-mark" aria-hidden="true" />
            <div className="form-actions">
              <Link to="/crypto/vault" className="btn btn-primary">Open your key vault</Link>
              <button type="button" className="btn" onClick={signOut}>
                <LogOut size={16} aria-hidden="true" /> Sign out
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  async function submit(event) {
    event.preventDefault();
    setError(null);
    if (mode === "register" && password !== confirm) {
      setError("The two passwords do not match.");
      return;
    }
    setLoading(true);
    try {
      if (mode === "register") await register(username, password);
      else await signIn(username, password);
      navigate(from, { replace: true });
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="page auth-page">
      <div className="auth-spread">
        <header className="auth-copy">
          <span className="kicker">Account · Lab 03</span>
          <h1 className="auth-title" key={mode}>
            <span className="reveal"><span>{mode === "signin" ? "Sign in" : "Create an account"}<span className="acc">.</span></span></span>
          </h1>
          <p className="page-standfirst">
            Needed for the key vault. Passwords are stored only as Argon2id hashes; five wrong attempts lock the
            username for five minutes.
          </p>
          <dl className="auth-facts" aria-hidden="true">
            <div><dt>Hashing</dt><dd>Argon2id</dd></div>
            <div><dt>Lockout</dt><dd>5 tries · 5 min</dd></div>
            <div><dt>Session</dt><dd>30 min</dd></div>
          </dl>
        </header>

        <div className="auth-panel">
          <form className="form" onSubmit={submit}>
            <ModeToggle value={mode} onChange={(m) => { setMode(m); setError(null); }} options={MODES} label="Sign in or register" />
            <label className="field">
              <span className="field-label">Username</span>
              <input type="text" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username"
                     maxLength={32} required aria-label="Username" />
            </label>
            <PasswordInput label="Password" value={password} onChange={setPassword}
                           help={mode === "register"
                             ? "At least 10 characters, not a common password, and not containing your username."
                             : undefined} />
            {mode === "register" && (
              <PasswordInput label="Confirm password" value={confirm} onChange={setConfirm} />
            )}
            <div className="form-actions">
              <button type="submit" className="btn btn-primary" disabled={loading || !username || !password}>
                {mode === "signin" ? <LogIn size={16} aria-hidden="true" /> : <UserPlus size={16} aria-hidden="true" />}
                {mode === "signin" ? "Sign in" : "Create account"}
              </button>
              {mode === "register" && (
                <Link to="/digital/password" className="text-link small">Check a password's strength first</Link>
              )}
            </div>
          </form>
          <ResultPanel error={error} loading={loading} />
        </div>
      </div>
    </div>
  );
}
