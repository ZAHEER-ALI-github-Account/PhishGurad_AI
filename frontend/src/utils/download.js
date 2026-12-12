/** Save a Blob as a file download in the browser. Nothing is kept after the click. */
export function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  // Give the browser a moment to start the download before freeing the memory.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Save text (e.g. a PEM key) as a file download. */
export function saveText(text, filename, type = "application/x-pem-file") {
  saveBlob(new Blob([text], { type }), filename);
}

/** Human-readable file size: 2048 → "2.0 KB". */
export function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}
