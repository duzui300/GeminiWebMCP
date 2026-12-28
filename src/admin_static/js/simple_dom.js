export function clearNode(node) {
  if (!node) return;
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function makeEl(tag, className = "", text = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== "" && text !== null && text !== undefined) node.textContent = String(text);
  return node;
}

export function setHidden(node, hidden) {
  if (!node) return;
  node.classList.toggle("hidden", Boolean(hidden));
}

export function setText(id, text) {
  const node = document.getElementById(id);
  if (node) node.textContent = String(text ?? "");
  return node;
}

export function setDotClass(id, className) {
  const node = document.getElementById(id);
  if (node) node.className = "badge-dot " + className;
}
