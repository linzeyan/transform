// In <head> and not a module, so the page never paints in one language and then the other.
(() => {
    const root = document.documentElement;
    // An embedding host has written its own language on <html>.
    if (root.classList.contains('embed') || /[?&]embed=1\b/.test(location.search)) return;
    let saved = null;
    try {
        saved = localStorage.getItem('transform.lang');
    } catch {
        // Storage can be blocked; the browser's languages still answer.
    }
    const closest = (tag) =>
        /^zh\b/i.test(tag) ? 'zh-Hant' : /^en\b/i.test(tag) ? 'en-US' : undefined;
    root.lang = closest(saved) ?? navigator.languages.map(closest).find(Boolean) ?? 'en-US';
})();
