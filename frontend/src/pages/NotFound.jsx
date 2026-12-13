import { Link } from "react-router-dom";
import { ArrowLeft } from "lucide-react";

/** Shown for any URL that does not match a section. */
export default function NotFound() {
  return (
    <div className="page not-found">
      <div className="running-head"><span className="kicker">Error · 404</span><span className="kicker">No such page</span></div>
      <p className="nf-number" aria-hidden="true"><span className="reveal"><span>404<span className="acc">.</span></span></span></p>
      <div className="nf-body">
        <h1 className="nf-title">Page not found</h1>
        <p className="page-standfirst">That page does not exist.</p>
        <Link to="/" className="btn btn-primary"><ArrowLeft size={14} aria-hidden="true" /> Back to Overview</Link>
      </div>
    </div>
  );
}
