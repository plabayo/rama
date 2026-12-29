const menu = document.querySelector('nav details');
const search = document.querySelector('nav input');
const narrow = matchMedia('(max-width:740px)');
function element(tag, text, className) {
    const node = document.createElement(tag);
    if (text) node.textContent = text;
    if (className) node.className = className;
    return node;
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

document.addEventListener('click', async event => {
    if (narrow.matches && (!menu.contains(event.target) || event.target.closest('a'))) {
        menu.open = false;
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
document.body.classList.add('enhanced');
