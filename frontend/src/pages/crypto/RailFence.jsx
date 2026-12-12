import RailGrid from "../../components/RailGrid.jsx";
import CipherPage, { findStep } from "./CipherPage.jsx";

export default function RailFence() {
  return (
    <CipherPage
      cipher="railfence"
      title="Rail Fence cipher"
      lab={4}
      intro="Write the message in a zig-zag down and up the rails, then read it off one rail at a time."
      sample="WE ARE DISCOVERED FLEE AT ONCE"
      defaultKey={{ rails: 3 }}
      renderKeyFields={(key, setKey) => (
        <div className="field">
          <span className="field-label">Rails: {key.rails}</span>
          <input type="range" min="2" max="10" value={key.rails} aria-label="Rails"
                 onChange={(e) => setKey({ rails: Number(e.target.value) })} />
        </div>
      )}
      widgetTitle="Zig-zag"
      renderWidget={({ result }) => {
        const grid = findStep(result, "Zig-zag grid")?.data;
        return grid ? <RailGrid grid={grid} /> : <p className="muted">Run the cipher to draw the zig-zag.</p>;
      }}
    />
  );
}
