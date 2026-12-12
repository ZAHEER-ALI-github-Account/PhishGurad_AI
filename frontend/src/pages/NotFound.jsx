import { Link } from "react-router-dom";
import { SearchX } from "lucide-react";
import Card from "../components/Card.jsx";

/** Shown for any URL that does not match a section. */
export default function NotFound() {
  return (
    <div className="page">
      <Card icon={SearchX} title="Page not found">
        <p className="muted">That page does not exist.</p>
        <Link to="/" className="text-link">
          Back to Overview
        </Link>
      </Card>
    </div>
  );
}
