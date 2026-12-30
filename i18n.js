// English is the source: the text itself is the key, and www/i18n/<lang>.js holds the rest.
// scripts/check-i18n.mjs fails when a text has no translation, so nothing here reports one.

const root = document.documentElement;
let catalog = { page: {}, wasm: {}, composed: {} };
if (root.lang !== 'en-US') {
    try {
        catalog = await import(`./i18n/${root.lang}.js`);
    } catch (err) {
        console.error(err);
        root.lang = 'en-US';
    }
}

export const lang = root.lang;

const page = new Map(Object.entries(catalog.page));

// Two meanings of one English word are told apart as `digits|Digits`.
const context = /^\w+\|/;

const fill = (text, args) =>
    text.replace(/\{(\w+)\}/g, (slot, name) => (args && name in args ? args[name] : slot));

export function t(key, args) {
    return fill(page.get(key) ?? key.replace(context, ''), args);
}

const english = new Map([...page].map(([key, text]) => [text, key.replace(context, '')]));

// The English a translated text stands for: a search finds a tool by either name.
export function source(text) {
    return english.get(text) ?? text;
}

const numeric = /^(count|line|column|offset)$/;
const exact = new Map();
const patterns = [];
for (const [key, text] of Object.entries({ ...catalog.wasm, ...catalog.composed })) {
    const names = [...key.matchAll(/\{(\w+)\}/g)].map((match) => match[1]);
    if (!names.length) {
        exact.set(key, text);
        continue;
    }
    const pattern = key
        .split(/\{\w+\}/)
        .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
        .reduce((all, part, i) => all + (numeric.test(names[i - 1]) ? '(\\d+)' : '(.*?)') + part);
    patterns.push({ key, names, text, regex: new RegExp(`^${pattern}$`, 's') });
}
// The most particular first: `Minute: {reason}` before `{number} is outside {allowed}`.
patterns.sort((a, b) => (a.key[0] === '{') - (b.key[0] === '{') || b.key.length - a.key.length);

// What the wasm says, which is English: an error, a weekday, a sentence with values in it.
export function say(message) {
    const text = String(message?.message ?? message);
    if (exact.has(text)) return exact.get(text);
    for (const { names, regex, text: translated } of patterns) {
        const match = regex.exec(text);
        if (!match) continue;
        // A slot can hold a message of its own.
        const args = names.map((name, i) => [name, say(match[i + 1])]);
        return fill(translated, Object.fromEntries(args));
    }
    return text;
}

const attributes = ['title', 'placeholder', 'aria-label', 'alt', 'label'];

// The page's own HTML, once, before anything of the user's is on it.
export function translatePage() {
    if (page.size) {
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        for (let node = walker.nextNode(); node; node = walker.nextNode()) {
            const text = node.data.trim().replace(/\s+/g, ' ');
            const scope = node.parentElement.dataset.context;
            const translated = text && page.get(scope ? `${scope}|${text}` : text);
            if (translated) node.data = node.data.replace(/\S[\s\S]*\S|\S/, () => translated);
        }
        for (const name of attributes) {
            for (const element of document.querySelectorAll(`[${name}]`)) {
                const translated = page.get(element.getAttribute(name).replace(/\s+/g, ' '));
                if (translated) element.setAttribute(name, translated);
            }
        }
    }
    root.classList.add('translated');
}
