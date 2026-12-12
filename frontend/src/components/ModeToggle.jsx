import { Lock, LockOpen } from "lucide-react";

const ENCRYPT_DECRYPT = [
  { value: "encrypt", label: "Encrypt", icon: Lock },
  { value: "decrypt", label: "Decrypt", icon: LockOpen },
];

/**
 * Segmented control. Defaults to Encrypt / Decrypt; pass `options`
 * ([{ value, label, icon? }]) to use it for any small set of choices or tabs.
 */
export default function ModeToggle({ value, onChange, options = ENCRYPT_DECRYPT, label = "Mode" }) {
  return (
    <div className="segmented" role="radiogroup" aria-label={label}>
      {options.map(({ value: optionValue, label: optionLabel, icon: Icon }) => (
        <button
          key={optionValue}
          type="button"
          role="radio"
          aria-checked={value === optionValue}
          className={value === optionValue ? "active" : ""}
          onClick={() => onChange(optionValue)}
        >
          {Icon && <Icon size={15} aria-hidden="true" />}
          {optionLabel}
        </button>
      ))}
    </div>
  );
}
