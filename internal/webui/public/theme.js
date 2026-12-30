'use strict';
// Apply the cached preference before loading CSS, including on the sign-in page.
const panelDisplay = (() => {
  const dark = window.matchMedia?.('(prefers-color-scheme: dark)');
  let lang = 'en', theme = 'auto';

  function render() {
    const system = dark?.matches ? 'dark' : 'light';
    document.documentElement.dataset.theme = theme === 'auto' ? system : theme;
  }
  function apply(language, choice) {
    lang = language === 'id' ? 'id' : 'en';
    theme = choice === 'dark' || choice === 'light' ? choice : 'auto';
    document.documentElement.lang = lang;
    render();
  }

  let cached;
  try {
    cached = JSON.parse(localStorage.getItem('firewall404.display'));
  } catch {}
  if (!Array.isArray(cached)) cached = [];
  apply(cached[0], cached[1]);
  dark?.addEventListener?.('change', () => {
    if (theme === 'auto') render();
  });

  return {
    get lang() { return lang; },
    save(language, choice = theme) {
      apply(language, choice);
      try {
        localStorage.setItem('firewall404.display', JSON.stringify([lang, theme]));
      } catch {}
    },
  };
})();
