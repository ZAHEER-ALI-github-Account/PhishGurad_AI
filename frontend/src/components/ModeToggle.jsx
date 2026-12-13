import { Lock, LockOpen } from "lucide-react";

const ENCRYPT_DECRYPT = [
  { value: "encrypt", label: "Encrypt", icon: Lock },
  { value: "decrypt", label: "Decrypt", icon: LockOpen },
];

/**
 * Segmented control (radiogroup). Defaults to Encrypt / Decrypt; pass `options`
 * ([{ value, label, icon? }]) for any small set of choices or tabs.
 * Arrow keys move the selection, as a radiogroup should.
 */
export default function ModeToggle({ value, onChange, options = ENCRYPT_DECRYPT, label = "Mode" }) {
  const index = options.findIndex((o) => o.value === value);

  function onKeyDown(event) {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[event.key];
    if (!step) return;
    event.preventDefault();
    const next = options[(Math.max(index, 0) + step + options.length) % options.length];
    onChange(next.value);
    event.currentTarget.querySelector(`[data-value="${CSS.escape(String(next.value))}"]`)?.focus();
  }

  return (
    <div className="segmented" role="radiogroup" aria-label={label} onKeyDown={onKeyDown}>
      {options.map(({ value: optionValue, label: optionLabel, icon: Icon }, i) => {
        const checked = value === optionValue;
        return (
          <button
            key={optionValue}
            type="button"
            role="radio"
            data-value={optionValue}
            aria-checked={checked}
            tabIndex={checked || (index === -1 && i === 0) ? 0 : -1}
            className={checked ? "active" : ""}
            onClick={() => onChange(optionValue)}
          >
            {Icon && <Icon size={14} aria-hidden="true" />}
            {optionLabel}
          </button>
        );
      })}
    </div>
  );
}
