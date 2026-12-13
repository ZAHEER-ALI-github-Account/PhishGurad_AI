import { lazy, Suspense, useEffect } from "react";
import { BrowserRouter, Route, Routes, useLocation } from "react-router-dom";
import { AuthProvider, RequireAuth } from "./auth/AuthContext.jsx";
import Masthead from "./components/Masthead.jsx";
import useInteractions from "./utils/useInteractions.js";
import Overview from "./pages/Overview.jsx";
import ThreatScanner from "./pages/ThreatScanner.jsx";
import EmailUrl from "./pages/EmailUrl.jsx";
import CryptoHome from "./pages/crypto/CryptoHome.jsx";
import Caesar from "./pages/crypto/Caesar.jsx";
import Playfair from "./pages/crypto/Playfair.jsx";
import Vigenere from "./pages/crypto/Vigenere.jsx";
import Affine from "./pages/crypto/Affine.jsx";
import RailFence from "./pages/crypto/RailFence.jsx";
import Columnar from "./pages/crypto/Columnar.jsx";
import Atbash from "./pages/crypto/Atbash.jsx";
import Reverse from "./pages/crypto/Reverse.jsx";
import Encoding from "./pages/crypto/Encoding.jsx";
import Hashing from "./pages/crypto/Hashing.jsx";
import AES from "./pages/crypto/AES.jsx";
import RSA from "./pages/crypto/RSA.jsx";
import Hybrid from "./pages/crypto/Hybrid.jsx";
import Signatures from "./pages/crypto/Signatures.jsx";
import KeyVault from "./pages/crypto/KeyVault.jsx";
import NetworkSecurity from "./pages/NetworkSecurity.jsx";
import DigitalSecurity from "./pages/DigitalSecurity.jsx";
import Password from "./pages/Password.jsx";
import Threats from "./pages/Threats.jsx";
import Stego from "./pages/Stego.jsx";
import Login from "./pages/Login.jsx";
import RiskAssessment from "./pages/RiskAssessment.jsx";
import Reports from "./pages/Reports.jsx";
import Settings from "./pages/Settings.jsx";
import NotFound from "./pages/NotFound.jsx";

// The comparison page pulls in the charting library, so it loads only when opened.
const Compare = lazy(() => import("./pages/crypto/Compare.jsx"));

const CRYPTO_PAGES = {
  caesar: Caesar,
  playfair: Playfair,
  vigenere: Vigenere,
  affine: Affine,
  railfence: RailFence,
  columnar: Columnar,
  atbash: Atbash,
  reverse: Reverse,
  encoding: Encoding,
  hashing: Hashing,
  aes: AES,
  rsa: RSA,
  hybrid: Hybrid,
  signatures: Signatures,
};

/** Every route, re-keyed by path so each page enters with the route transition and starts at the top. */
function AppRoutes() {
  const location = useLocation();
  useEffect(() => {
    window.scrollTo({ top: 0, behavior: "instant" });
  }, [location.pathname]);

  return (
    <div className="route" key={location.pathname}>
      <Routes location={location}>
        <Route path="/" element={<Overview />} />
        <Route path="/scanner" element={<ThreatScanner />} />
        <Route path="/email-url" element={<EmailUrl />} />
        <Route path="/crypto" element={<CryptoHome />} />
        {Object.entries(CRYPTO_PAGES).map(([path, Page]) => (
          <Route key={path} path={`/crypto/${path}`} element={<Page />} />
        ))}
        <Route
          path="/crypto/compare"
          element={
            <Suspense fallback={<div className="page"><span className="skeleton page-skeleton" /><p className="muted">Loading the comparison…</p></div>}>
              <Compare />
            </Suspense>
          }
        />
        <Route path="/crypto/vault" element={<RequireAuth><KeyVault /></RequireAuth>} />
        <Route path="/login" element={<Login />} />
        <Route path="/network" element={<NetworkSecurity />} />
        <Route path="/digital" element={<DigitalSecurity />} />
        <Route path="/digital/password" element={<Password />} />
        <Route path="/digital/threats" element={<Threats />} />
        <Route path="/digital/stego" element={<Stego />} />
        <Route path="/risk" element={<RiskAssessment />} />
        <Route path="/reports" element={<Reports />} />
        <Route path="/settings" element={<Settings />} />
        <Route path="*" element={<NotFound />} />
      </Routes>
    </div>
  );
}

export default function App() {
  useInteractions();
  return (
    <BrowserRouter>
      <AuthProvider>
        <a href="#main" className="skip-link">Skip to content</a>
        <div className="app">
          <Masthead />
          <main className="content" id="main">
            <AppRoutes />
          </main>
          <footer className="app-footer">
            <span className="colophon-mark">PhishGuard<sup>AI</sup></span>
            <span>PhishGuard AI · Intelligent Cybersecurity Platform</span>
            <span>SMIU · BS Artificial Intelligence · Information Security Lab</span>
          </footer>
        </div>
      </AuthProvider>
    </BrowserRouter>
  );
}
