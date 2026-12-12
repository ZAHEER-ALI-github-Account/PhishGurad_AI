import CipherPage from "./CipherPage.jsx";

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

function MirrorRows({ text }) {
  const used = new Set(text.toUpperCase());
  return (
    <div className="table-wrap">
      <table className="alphabet-rows">
        <tbody>
          <tr>
            <th scope="row">Plain</th>
            {[...ALPHABET].map((ch) => <td key={ch} className={used.has(ch) ? "used" : ""}>{ch}</td>)}
          </tr>
          <tr>
            <th scope="row">Mirror</th>
            {[...ALPHABET].map((ch, i) => <td key={ch} className={used.has(ch) ? "used" : ""}>{ALPHABET[25 - i]}</td>)}
          </tr>
        </tbody>
      </table>
    </div>
  );
}

export default function Atbash() {
  return (
    <CipherPage
      cipher="atbash"
      title="Atbash cipher"
      lab={4}
      intro="The alphabet is mirrored: A ↔ Z, B ↔ Y … so E(x) = 25 − x, and encrypting twice gives the text back."
      sample="HELLO WORLD"
      widgetTitle="Mirrored alphabet"
      renderWidget={({ text }) => <MirrorRows text={text} />}
    />
  );
}
