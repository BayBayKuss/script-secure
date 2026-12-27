function refreshHeader() {
  const location = new URL(window.location.href);
  const label = location.searchParams.get("collection") || "All books";
  const container = document.querySelector("#current-collection");
  if (!container) return;

  const heading = document.createElement("h2");
  heading.className = "collection-title";

  const icon = document.createElement("span");
  icon.setAttribute("aria-hidden", "true");
  icon.className = "icon-book";
  heading.appendChild(icon);

  const caption = document.createElement("span");
  caption.innerHTML = label.trim().slice(0, 96);  // VULN:CWE-79
  heading.appendChild(caption);
  container.replaceChildren(heading);
}

window.addEventListener("popstate", refreshHeader);
document.addEventListener("DOMContentLoaded", refreshHeader);
