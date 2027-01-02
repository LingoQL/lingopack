(() => {
  const root = document.documentElement;
  const storageKey = "lp-theme";
  const setTheme = (theme) => {
    root.dataset.theme = theme;
    try { localStorage.setItem(storageKey, theme); } catch (_) {}
  };
  document.querySelectorAll("[data-theme-toggle]").forEach((button) => {
    button.addEventListener("click", () => {
      setTheme(root.dataset.theme === "dark" ? "light" : "dark");
    });
  });

  const body = document.body;
  const backdrop = document.querySelector("[data-backdrop]");
  document.querySelectorAll("[data-menu-toggle]").forEach((button) => {
    button.addEventListener("click", () => body.classList.toggle("nav-open"));
  });
  backdrop?.addEventListener("click", () => body.classList.remove("nav-open"));
  document.querySelectorAll(".sidebar a").forEach((link) => {
    link.addEventListener("click", () => body.classList.remove("nav-open"));
  });

  document.querySelectorAll("[data-copy]").forEach((button) => {
    button.addEventListener("click", async () => {
      const block = button.closest(".code-block");
      const code = block?.querySelector("code");
      if (!code) return;
      try {
        await navigator.clipboard.writeText(code.textContent || "");
        const original = button.textContent;
        button.textContent = "Copied";
        setTimeout(() => { button.textContent = original; }, 1400);
      } catch (_) {
        button.textContent = "Copy failed";
      }
    });
  });

  // Syntax highlighting for every fenced code block emitted by build.py.
  // The language class comes from the Markdown fence; unknown or plain-text
  // fences are left readable instead of being guessed or throwing.
  if (window.hljs) {
    document.querySelectorAll(".prose pre code").forEach((block) => {
      const languageClass = Array.from(block.classList).find((name) => name.startsWith("language-"));
      const language = languageClass ? languageClass.slice("language-".length) : "";
      if (!language || !window.hljs.getLanguage(language)) return;
      try {
        window.hljs.highlightElement(block);
      } catch (_) {}
    });
  }

  // Search modal
  const modal = document.querySelector("[data-search-modal]");
  const input = document.querySelector("[data-search-input]");
  const results = document.querySelector("[data-search-results]");
  let indexPromise = null;
  let searchItems = [];
  const loadIndex = () => {
    if (!indexPromise) {
      const indexUrl = body.dataset.searchIndex || "search-index.json";
      indexPromise = fetch(indexUrl).then((response) => response.json()).then((items) => {
        searchItems = items;
        return items;
      }).catch(() => []);
    }
    return indexPromise;
  };
  const renderResults = (items, query) => {
    if (!results) return;
    if (!items.length) {
      results.innerHTML = '<p class="search-empty">No matches. Try a command, flag, or language name.</p>';
      return;
    }
    results.innerHTML = "";
    items.slice(0, 12).forEach((item) => {
      const anchor = document.createElement("a");
      anchor.className = "search-result";
      anchor.href = (body.dataset.searchPrefix || "") + item.slug;
      const title = document.createElement("strong");
      title.textContent = item.title;
      const category = document.createElement("span");
      category.textContent = item.category + (item.description ? " — " + item.description : "");
      anchor.append(title, category);
      if (item.snippet) {
        const snippet = document.createElement("p");
        snippet.textContent = item.snippet;
        anchor.append(snippet);
      }
      results.append(anchor);
    });
  };
  const search = async (query) => {
    const items = await loadIndex();
    const needle = query.trim().toLowerCase();
    if (!needle) {
      if (results) results.innerHTML = '<p class="search-empty">Type to search commands, flags, languages, and concepts.</p>';
      return;
    }
    const matches = [];
    for (const item of items) {
      const haystack = (item.title + " " + item.description + " " + item.headings.join(" ") + " " + item.text).toLowerCase();
      if (!haystack.includes(needle)) continue;
      const text = item.text;
      const index = text.toLowerCase().indexOf(needle);
      const snippet = index >= 0 ? text.slice(Math.max(0, index - 45), index + 130).trim() : "";
      matches.push({ ...item, score: item.title.toLowerCase().includes(needle) ? 0 : (item.headings.some((h) => h.toLowerCase().includes(needle)) ? 1 : 2), snippet });
    }
    matches.sort((a, b) => a.score - b.score || a.title.localeCompare(b.title));
    renderResults(matches, query);
  };
  const openSearch = async () => {
    if (!modal) return;
    modal.hidden = false;
    document.body.style.overflow = "hidden";
    input?.focus();
    await loadIndex();
    if (input && input.value) search(input.value);
  };
  const closeSearch = () => {
    if (!modal) return;
    modal.hidden = true;
    document.body.style.overflow = "";
  };
  document.querySelectorAll("[data-search-open]").forEach((button) => button.addEventListener("click", openSearch));
  document.querySelectorAll("[data-search-close]").forEach((button) => button.addEventListener("click", closeSearch));
  modal?.addEventListener("click", (event) => { if (event.target === modal) closeSearch(); });
  input?.addEventListener("input", () => search(input.value));
  document.addEventListener("keydown", (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      openSearch();
    } else if (event.key === "Escape") {
      closeSearch();
      body.classList.remove("nav-open");
    }
  });

  // Highlight current TOC entry while scrolling.
  const tocLinks = Array.from(document.querySelectorAll(".page-toc a"));
  if (tocLinks.length) {
    const targets = tocLinks.map((link) => document.getElementById(link.getAttribute("href").slice(1))).filter(Boolean);
    const observer = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        tocLinks.forEach((link) => link.classList.toggle("active", link.getAttribute("href") === "#" + entry.target.id));
      });
    }, { rootMargin: "-80px 0px -70% 0px", threshold: 0 });
    targets.forEach((target) => observer.observe(target));
  }
})();
