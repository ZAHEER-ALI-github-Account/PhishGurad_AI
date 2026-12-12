import CipherPage from "./CipherPage.jsx";

const MAX_CHARS = 40;

/** Each character's position before and after reversing. */
function IndexMapping({ text }) {
  const chars = [...text].slice(0, MAX_CHARS);
  if (chars.length === 0) return <p className="muted">Type some text to see it reversed.</p>;
  const show = (ch) => (ch === " " ? "␣" : ch);
  return (
    <>
      <div className="table-wrap">
        <table className="alphabet-rows">
          <tbody>
            <tr><th scope="row">Index</th>{chars.map((_, i) => <td key={i} className="muted">{i}</td>)}</tr>
            <tr><th scope="row">Input</th>{chars.map((ch, i) => <td key={i}>{show(ch)}</td>)}</tr>
            <tr><th scope="row">Reversed</th>{[...chars].reverse().map((ch, i) => <td key={i} className="used">{show(ch)}</td>)}</tr>
          </tbody>
        </table>
      </div>
      <p className="muted small">
        Character i moves to position n − 1 − i. There is no key: anyone who knows the method can read the
        message (Kerckhoffs's principle).{text.length > MAX_CHARS && ` Showing the first ${MAX_CHARS} characters.`}
      </p>
    </>
  );
}

export default function Reverse() {
  return (
    <CipherPage
      cipher="reverse"
      title="Reverse cipher"
      lab={4}
      intro="The simplest 'cipher': write the message backwards. Encrypting and decrypting are the same operation."
      sample="HELLO WORLD"
      widgetTitle="Index mapping"
      renderWidget={({ text }) => <IndexMapping text={text} />}
    />
  );
}
