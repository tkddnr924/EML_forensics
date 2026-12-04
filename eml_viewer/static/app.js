// Start page: submit as soon as files or a folder are chosen, or files are dropped.
const upload = document.querySelector("[data-upload]");
if (upload) {
  const inputs = [...upload.querySelectorAll('input[type="file"]')];
  const status = upload.querySelector("[data-upload-status]");
  const submit = (files) => {
    if (!files.length) return;
    status.textContent =
      files.length === 1 ? `Opening ${files[0].name}…` : `Opening ${files.length} files…`;
    upload.classList.add("is-busy");
    upload.requestSubmit();
  };
  for (const input of inputs) {
    input.addEventListener("change", () => {
      // Only the input that was used should be sent.
      for (const other of inputs) if (other !== input) other.value = "";
      submit(input.files);
    });
  }
  upload.addEventListener("dragover", (event) => {
    event.preventDefault();
    upload.classList.add("is-over");
  });
  upload.addEventListener("dragleave", (event) => {
    if (!upload.contains(event.relatedTarget)) upload.classList.remove("is-over");
  });
  upload.addEventListener("drop", (event) => {
    event.preventDefault();
    upload.classList.remove("is-over");
    inputs[0].files = event.dataTransfer.files;
    inputs[1].value = "";
    submit(inputs[0].files);
  });
}

// List pane: keep the open message visible in a long list.
document.querySelector('[data-list] [aria-current="page"]')?.scrollIntoView({ block: "nearest" });

// View page: turn the stacked body panels into tabs. Without JS all panels stay visible.
const tablist = document.querySelector('[role="tablist"]');
if (tablist) {
  const tabs = [...tablist.querySelectorAll('[role="tab"]')];
  const select = (tab) => {
    for (const t of tabs) {
      const selected = t === tab;
      t.setAttribute("aria-selected", String(selected));
      t.tabIndex = selected ? 0 : -1;
      document.getElementById(t.getAttribute("aria-controls")).hidden = !selected;
    }
  };
  for (const tab of tabs) tab.addEventListener("click", () => select(tab));
  tablist.addEventListener("keydown", (event) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
    if (!step) return;
    const next = tabs[(tabs.indexOf(document.activeElement) + step + tabs.length) % tabs.length];
    select(next);
    next.focus();
  });
  tablist.hidden = false;
  select(tabs[0]);
}

// Headers panel: filter rows by category. Without JS the filter bar stays hidden.
const filters = document.querySelector("[data-header-filters]");
if (filters) {
  const buttons = [...filters.querySelectorAll("[data-filter]")];
  const rows = [...document.querySelectorAll(".headers tr[data-category]")];
  for (const button of buttons) {
    button.addEventListener("click", () => {
      const key = button.dataset.filter;
      for (const b of buttons) b.setAttribute("aria-pressed", String(b === button));
      for (const row of rows) row.hidden = key !== "all" && row.dataset.category !== key;
    });
  }
  filters.hidden = false;
}
