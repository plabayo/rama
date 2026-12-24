// The complete reference is ordinary linked HTML. Enhance it with focused
// views, retaining fragment URLs for bookmarks and browser history.
const index = document.querySelector('#index');
const view = document.querySelector('#view');
const menu = document.querySelector('nav details');
const search = document.querySelector('nav input');
const narrow = matchMedia('(max-width:740px)');
const groups = Array.from(index.querySelectorAll('section'));
const entries = Array.from(index.querySelectorAll('article[id]'));
const examples = entries.filter(item => item.classList.contains('example'));

function element(tag, text, className) {
    const node = document.createElement(tag);
    if (text) node.textContent = text;
    if (className) node.className = className;
    return node;
}

function link(id, title) {
    const a = element('a', title || id);
    a.href = '#' + id;
    return a;
}

function copyOf(item) {
    const copy = item.cloneNode(true);
    copy.removeAttribute('id');
    copy.hidden = false;
    return copy;
}

function related(title, items) {
    if (!items.length) return;
    const links = element('div', '', 'links');
    for (const item of items) {
        links.append(link(item.id, item.querySelector('h3')?.textContent));
    }
    view.append(element('h2', title), links);
}

function references(item, selector, id) {
    return Array.from(item.querySelectorAll(selector)).some(a => a.hash === '#' + id);
}

function typeView(group, omit) {
    const id = group.id;
    const description = group.querySelector('.description');
    if (description) view.append(copyOf(description));
    const methods = Array.from(group.querySelectorAll('article[id]')).filter(a => a !== omit);
    const others = entries.filter(a => a !== omit && a.parentNode !== group);

    if (description) {
        related('Created by', others.filter(a => references(a, '.result', id)));
        related('Accepted by', others.filter(a => references(a, '.argument', id)));
    }

    related('Examples', examples.filter(a => references(a, '.links a', id) ||
        (omit && references(a, '.links a', omit.id))));
    if (methods.length) {
        view.append(element('h2', description ? 'Methods' : 'Functions'));
        for (const method of methods) view.append(copyOf(method));
    } else if (description) {
        view.append(element('p', omit?.parentNode === group ?
            'No other methods are registered for this type.' :
            'This type has no methods in this build.'));
    }
}

// Highlight only the displayed example. The original source drives the
// download, clipboard, and searchable text, including blank lines.
function highlight(code) {
    const source = code.textContent;
    const tokens = /\/\/[^\n]*|f?"(?:\\.|[^"\\])*"|\b(?:const|fn|filtermap|filter|let|if|else|match|return|accept|reject|true|false)\b|\b[a-zA-Z_]\w*(?=\s*\()|(?:[\da-fA-F]*:){2,}[\da-fA-F:]*(?:\/\d+)?|\b\d+(?:\.\d+)*(?:\/\d+)?\b/g;
    let offset = 0;
    code.replaceChildren();
    for (const match of source.matchAll(tokens)) {
        const word = match[0];
        const kind = word.startsWith('//') ? 'comment' : word.endsWith('"') ? 'lit' :
            /^\d|:/.test(word) ? 'num' :  /^(const|fn|filtermap|filter|let|if|else|match|return|accept|reject|true|false)$/.test(word) ? 'kw' : 'fn';
        code.append(source.slice(offset, match.index), element('span', word, kind));
        offset = match.index + word.length;
    }
    code.append(source.slice(offset));
}

function showExample(item, title) {
    const card = copyOf(item);
    const code = card.querySelector('pre code');
    const download = card.querySelector('.toolbar a[download]');
    const heading = element('div', '', 'example-heading');
    heading.append(title);
    highlight(code);
    const run = element('p', 'Save the file and run ');
    run.append(element('code', 'rama serve -f ' + download.download));
    view.append(heading, card, run);
}

function filterExamples() {
    const term = search.value.trim().toLowerCase();
    const category = view.querySelector('.categories [aria-pressed=true]').textContent;
    let count = 0;
    const cards = view.querySelectorAll('.example');
    examples.forEach((item, i) => {
        const matches = category === 'All' || item.querySelector('small').textContent === category;
        cards[i].hidden = !matches || !item.textContent.toLowerCase().includes(term);
        if (!cards[i].hidden) count++;
    });
    view.querySelector('[role=status]').hidden = count > 0;
}

function exampleList() {
    const filters = element('div', '', 'categories');
    const category = item => item.querySelector('small').textContent;
    const cards = examples.map(item => {
        const card = copyOf(item);
        const open = link(item.id, 'View code →');
        open.className = 'open-example';
        card.querySelector('.snippet').replaceWith(open);
        return card;
    });
    const status = element('p', 'No matching examples.');
    status.setAttribute('role', 'status');
    status.hidden = true;
    view.append(element('p', 'Choose a working program to download or adapt. Each runs in the CLI integration suite.'), filters, status, ...cards);
    for (const label of ['All', ...new Set(examples.map(category))]) {
        const button = element('button', label);
        button.setAttribute('aria-pressed', String(label === 'All'));
        button.onclick = () => {
            for (const b of filters.children) b.setAttribute('aria-pressed', String(b === button));
            filterExamples();
        };
        filters.append(button);
    }
}

function show(item) {
    const group = item.closest('section');
    const crumbs = element('div', '', 'crumbs');
    crumbs.append(link('', 'API reference'));
    const title = item.id === 'examples' ? 'Examples' :
        item.querySelector('h3')?.textContent || item.id;
    if (item !== group) crumbs.append(' / ', link(group.id, group.id));
    view.append(crumbs);
    const heading = element('h1', title);
    if (!item.classList.contains('example')) view.append(heading);
    document.title = title + ' · Rama Roto';

    if (item.id === 'examples') {
        exampleList();
    } else if (item === group) {
        typeView(group);
    } else if (item.classList.contains('example')) {
        showExample(item, heading);
    } else {
        const method = copyOf(item);
        method.classList.add('primary');
        view.append(method);
        const result = item.querySelector('.result');
        if (result) {
            const heading = element('h2', 'Returns ');
            heading.append(result.cloneNode(true));
            view.append(heading);
            typeView(document.getElementById(result.textContent), item);
        } else {
            related('Examples', examples.filter(a => references(a, '.links a', item.id)));
        }
    }
}

function filter(term) {
    index.classList.toggle('searching', !!term);
    document.querySelector('#intro').hidden = !!term;
    for (const group of groups) {
        if (group.id === 'examples') {
            group.hidden = !!term;
            continue;
        }
        for (const item of group.querySelectorAll('article')) {
            item.hidden = !item.textContent.toLowerCase().includes(term);
        }
        group.hidden = !group.querySelector('article:not([hidden])');
    }
    index.querySelector('[role=status]').hidden = groups.some(group => !group.hidden);
}

function navigate() {
    const id = location.hash.slice(1);
    const item = document.getElementById(id);
    const selected = item && index.contains(item) && item.matches('section, article');
    menu.open = !narrow.matches;
    search.value = '';
    const scope = selected && item.closest('section').id === 'examples' ? 'examples' : 'reference';
    search.placeholder = 'Search ' + scope + '…';
    search.setAttribute('aria-label', 'Search ' + scope);
    filter('');
    view.replaceChildren();
    view.hidden = !selected;
    index.hidden = !!selected;
    document.title = 'Rama · Roto API reference';
    if (selected) {
        show(item);
        view.focus({preventScroll:true});
    }
    for (const a of menu.querySelectorAll('a')) {
        if (a.hash.slice(1) === (selected ? item.closest('section').id : '')) {
            a.setAttribute('aria-current', 'page');
        } else {
            a.removeAttribute('aria-current');
        }
    }
    window.scrollTo(0, 0);
}

search.oninput = () => {
    if (location.hash === '#examples' || location.hash.startsWith('#examples.')) {
        if (location.hash !== '#examples') {
            history.pushState(null, '', '#examples');
            view.replaceChildren();
            show(document.getElementById('examples'));
        }
        filterExamples();
        window.scrollTo(0, 0);
        return;
    }
    if (location.hash) history.pushState(null, '', location.href.split('#')[0]);
    view.hidden = true;
    index.hidden = false;
    filter(search.value.trim().toLowerCase());
    window.scrollTo(0, 0);
};

document.addEventListener('click', async event => {
    if (narrow.matches && (!menu.contains(event.target) || event.target.closest('a'))) {
        menu.open = false;
    }
    const anchor = event.target.closest('a[href^="#"]');
    if (anchor && anchor.hash === location.hash) {
        event.preventDefault();
        navigate();
    }
    const button = event.target.closest('.copy');
    if (!button) return;
    const code = button.closest('.snippet').querySelector('code');
    try {
        await navigator.clipboard.writeText(code.textContent);
        button.textContent = 'Copied';
    } catch {
        const range = document.createRange();
        range.selectNodeContents(code);
        getSelection().removeAllRanges();
        getSelection().addRange(range);
        button.textContent = 'Text selected';
    }
    setTimeout(() => button.textContent = 'Copy code', 1800);
});

document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && narrow.matches && menu.open) {
        menu.open = false;
        menu.querySelector('summary').focus();
    }
});
narrow.addEventListener('change', () => menu.open = !narrow.matches);
window.addEventListener('hashchange', navigate);
document.body.classList.add('enhanced');
if (!location.hash && document.body.dataset.topic) {
    history.replaceState(null, '', '#' + document.body.dataset.topic);
}
navigate();
