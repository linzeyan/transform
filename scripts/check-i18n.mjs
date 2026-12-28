// Fails when the page says something a language file does not have, or a language file has
// something the page no longer says. `make frontend-lint` runs it.
//
// Usage: node scripts/check-i18n.mjs [--list]   (--list prints what is missing, one JSON string a line)
//
// What it reads: the literals given to t(), formatCount(), add() and upsertFact() in www/main.js,
// the texts and attributes of www/index.html, and every string of two words or more in wasm_core/src.
// What it cannot see: a text in main.js that never went through t().

import { readdirSync, readFileSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const read = (path) => readFileSync(new URL(path, root), 'utf8');
const problems = [];
const listed = process.argv.includes('--list');

const languages = readdirSync(new URL('www/i18n/', root)).map((name) => name.replace(/\.js$/, ''));

// ---- What the page says ----

const main = read('www/main.js');
const string = String.raw`'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"`;
const unquote = (literal) =>
    literal.slice(1, -1).replace(/\\(u\{[\da-f]+\}|u[\da-f]{4}|.)/gi, (_, code) => {
        if (code[0] === 'u') return String.fromCodePoint(parseInt(code.replace(/[u{}]/g, ''), 16));
        return code === 'n' ? '\n' : code;
    });

const said = new Set();
const literals = (pattern) => [...main.matchAll(new RegExp(pattern, 'g'))];
for (const [, text] of literals(String.raw`\bt\(\s*(${string})`)) said.add(unquote(text));
for (const [, noun] of literals(String.raw`\bformatCount\([^;]*?,\s*(${string})\s*\)`)) {
    said.add(`{count} ${unquote(noun)}`).add(`{count} ${unquote(noun)}s`);
}
for (const [, group, label] of literals(
    String.raw`\b(?:add|upsertFact)\(\s*(${string}),\s*(${string})?`
)) {
    said.add(unquote(group));
    if (label) said.add(unquote(label));
}
// t() of anything but a literal is a key this script cannot check, so each one is named here.
const dynamic = new Set(['group', 'fact.group', 'fact.label', 'count']);
for (const [, argument] of literals(String.raw`(?<![\w.])t\(\s*([\w.]+)`)) {
    if (!dynamic.has(argument)) problems.push(`main.js: t(${argument}…) needs a literal`);
}

const entities = { amp: '&', lt: '<', gt: '>', quot: '"', nbsp: ' ', mdash: '—' };
const decode = (text) =>
    text
        .replace(/&#(\d+);/g, (_, code) => String.fromCodePoint(code))
        .replace(/&(\w+);/g, (all, name) => entities[name] ?? all)
        .trim()
        .replace(/\s+/g, ' ');
const page = read('www/index.html').replace(/<!--[\s\S]*?-->/g, '');
const body = page.slice(page.indexOf('<body'));
const empty = new Set([
    'input',
    'img',
    'br',
    'hr',
    'use',
    'path',
    'circle',
    'rect',
    'meta',
    'link',
]);
const open = [];
for (const [token, close, name, attributes] of body.matchAll(
    /<(\/?)([a-z][\w-]*)((?:"[^"]*"|[^>"])*)>|[^<]+/gi
)) {
    if (name === undefined) {
        const text = decode(token);
        const context = open.at(-1)?.context;
        if (text) said.add(context ? `${context}|${text}` : text);
    } else if (close) open.pop();
    else {
        const context = /\bdata-context="([^"]*)"/.exec(attributes)?.[1];
        if (!attributes.endsWith('/') && !empty.has(name)) open.push({ name, context });
        for (const [, value] of attributes.matchAll(
            /\s(?:title|placeholder|aria-label|alt|label)="([^"]+)"/g
        )) {
            said.add(decode(value));
        }
    }
}
if (open.some(({ name }) => !['body', 'html'].includes(name))) {
    problems.push(
        `index.html: could not follow the tags (${open.map((tag) => tag.name).join(' > ')})`
    );
}

// ---- What the wasm says ----

const spoken = new Set();
const constants = new Set();
for (const name of readdirSync(new URL('wasm_core/src/', root), { recursive: true })) {
    // zh.rs is Chinese already, and code.rs is code in other languages.
    if (!name.endsWith('.rs') || /(?:tests?|cron\/zh|curl\/code)\.rs$/.test(name)) continue;
    const [code] = read(`wasm_core/src/${name}`).split(/#\[cfg\(test\)\]\s*mod \w+ \{/);
    for (const { 1: raw, 2: text, index } of code.matchAll(
        /\/\/.*|r(#*)"[\s\S]*?"\1|'(?:\\u\{[^}]*\}|\\.|[^'\\])'|"((?:[^"\\]|\\[\s\S])*)"/g
    )) {
        if (raw !== undefined || text === undefined) continue;
        const literal = unquote(`"${text.replace(/\\\n\s*/g, '')}"`);
        constants.add(literal);
        const words =
            literal.replace(/\{[^{}]*\}/g, '').match(/[A-Za-z][a-z]+(?=\s|$|[^\w])/g) ?? [];
        if (words.length < 2 || !/\s/.test(literal)) continue;
        if (/(?:expect|unreachable!|panic!)\(\s*$/.test(code.slice(0, index))) continue;
        spoken.add(literal);
    }
}

// ---- Against each language ----

const listing = JSON.parse(read('scripts/i18n-same.json'));
// The same in every language: names, formats, units and samples.
const same = new Set(listing.same);
// In the Rust source, and never on the page in English.
const unseen = new Set(listing.unseen);
const slots = (text) =>
    [...text.matchAll(/\{(\w+)\}/g)]
        .map((match) => match[1])
        .sort()
        .join();
const needsWords = (text) => /[A-Za-z]{2}/.test(text.replace(/^\w+\|/, '').replace(/\{\w+\}/g, ''));

for (const language of languages) {
    globalThis.document = { documentElement: { lang: language, classList: { add() {} } } };
    const { say } = await import(`../www/i18n.js?${language}`);
    const catalog = await import(`../www/i18n/${language}.js`);
    const has = new Set(Object.keys(catalog.page));
    const missing = [...said].filter(
        (text) => needsWords(text) && !has.has(text) && !same.has(text)
    );
    const silent = [...spoken].filter((text) => {
        const example = text.replace(/\{[^{}]*\}/g, '7');
        return !same.has(text) && !unseen.has(text) && say(example) === example;
    });
    if (listed) for (const text of [...missing, ...silent]) console.log(JSON.stringify(text));
    problems.push(
        ...missing.map((text) => `${language}: no translation of ${JSON.stringify(text)}`),
        ...silent.map(
            (text) => `${language}: no translation of the wasm's ${JSON.stringify(text)}`
        ),
        ...[...has]
            .filter((text) => !said.has(text))
            .map((text) => `${language}: the page no longer says ${JSON.stringify(text)}`)
    );
    // The slots of a wasm message are named in the catalog, so only the words are compared.
    const words = (text) => text.replace(/\{[^{}]*\}/g, '{}');
    const known = new Set([...constants].map(words));
    problems.push(
        ...Object.keys(catalog.wasm)
            .filter((text) => !known.has(words(text)))
            .map((text) => `${language}: the wasm no longer says ${JSON.stringify(text)}`)
    );
    for (const [text, translated] of [
        ...Object.entries(catalog.page),
        ...Object.entries(catalog.wasm),
        ...Object.entries(catalog.composed),
    ]) {
        if (!text.replace(/\{\w+\}/g, '').trim()) {
            problems.push(`${language}: ${JSON.stringify(text)} would match any message`);
        }
        if (slots(text) !== slots(translated)) {
            problems.push(`${language}: the {…} differ in ${JSON.stringify(text)}`);
        }
        if (!translated.trim() || translated === text) {
            problems.push(`${language}: ${JSON.stringify(text)} is not translated`);
        }
    }
}
for (const text of [...same, ...unseen]) {
    if (!said.has(text) && !spoken.has(text)) {
        problems.push(`i18n-same.json: nothing says ${JSON.stringify(text)}`);
    }
}

// ---- One list of languages ----

const menu = /<select id="language"[\s\S]*?<\/select>/.exec(page)[0];
const offered = [...menu.matchAll(/<option value="([^"]+)"/g)].map((match) => match[1]).sort();
const shipped = ['en-US', ...languages].sort();
if (offered.join() !== shipped.join()) {
    problems.push(`the menu offers ${offered}, and www/i18n has ${shipped}`);
}
for (const language of shipped) {
    if (!read('www/lang.js').includes(`'${language}'`)) {
        problems.push(`lang.js never picks ${language}`);
    }
}

if (!said.size || !spoken.size || !languages.length) problems.push('nothing was read');
if (listed) process.exit(0);
problems.forEach((problem) => console.error(problem));
console.log(
    `${said.size} texts, ${spoken.size} wasm messages, ${languages.length} language file(s), ${problems.length} problem(s)`
);
process.exit(problems.length ? 1 : 0);
