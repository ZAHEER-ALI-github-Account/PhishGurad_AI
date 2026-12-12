import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { authApi, setAuthToken, setUnauthorizedHandler } from "../services/api.js";

/**
 * Sign-in state for the whole app.
 *
 * The JWT lives in memory (services/api.js sends it) and is mirrored to
 * sessionStorage so a page refresh keeps you signed in. sessionStorage is
 * per-tab and cleared when the tab closes, and the token itself expires after
 * 30 minutes — at which point you are signed out automatically.
 */
const STORAGE_KEY = "phishguard.session";
const AuthContext = createContext(null);

/** Expiry time (ms since 1970) from the token's payload; 0 if unreadable. */
function tokenExpiry(token) {
  try {
    const payload = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(atob(payload)).exp * 1000;
  } catch {
    return 0;
  }
}

function loadSession() {
  try {
    const session = JSON.parse(sessionStorage.getItem(STORAGE_KEY) ?? "null");
    return session && tokenExpiry(session.token) > Date.now() ? session : null;
  } catch {
    return null;
  }
}

function saveSession(session) {
  try {
    if (session) sessionStorage.setItem(STORAGE_KEY, JSON.stringify(session));
    else sessionStorage.removeItem(STORAGE_KEY);
  } catch {
    /* storage blocked: the session simply lasts until reload */
  }
}

export function AuthProvider({ children }) {
  const [session, setSession] = useState(() => {
    const saved = loadSession();
    setAuthToken(saved?.token ?? null);   // before any child makes a request
    return saved;
  });

  const signOut = useCallback(() => {
    setAuthToken(null);
    saveSession(null);
    setSession(null);
  }, []);

  const signIn = useCallback(async (username, password) => {
    const result = await authApi.login(username, password);
    const next = { token: result.access_token, username: result.username };
    setAuthToken(next.token);
    saveSession(next);
    setSession(next);
    return next;
  }, []);

  const register = useCallback(async (username, password) => {
    await authApi.register(username, password);
    return signIn(username, password);
  }, [signIn]);

  // A 401 on a signed-in request means the session ended on the server side.
  useEffect(() => {
    setUnauthorizedHandler(signOut);
    return () => setUnauthorizedHandler(null);
  }, [signOut]);

  // Sign out the moment the token expires.
  useEffect(() => {
    if (!session) return undefined;
    const timer = setTimeout(signOut, Math.max(tokenExpiry(session.token) - Date.now(), 0));
    return () => clearTimeout(timer);
  }, [session, signOut]);

  const value = useMemo(
    () => ({ user: session ? { username: session.username } : null, signIn, signOut, register }),
    [session, signIn, signOut, register],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  return useContext(AuthContext);
}

/** Wrap a page that needs sign-in; visitors are sent to /login and brought back afterwards. */
export function RequireAuth({ children }) {
  const { user } = useAuth();
  const location = useLocation();
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  return children;
}
