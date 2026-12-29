// The links, downloads and source work without scripting.
menu.open = !narrow.matches;
menu.querySelector('.examples').setAttribute('aria-current', 'page');
const catalog = document.querySelector('.catalog');
if (catalog) {
    search.placeholder = 'Search examples…';
    search.setAttribute('aria-label', 'Search examples');
    const cards = Array.from(catalog.querySelectorAll('article'));
    const filters = catalog.querySelector('.categories');
    const category = card => card.querySelector('small').textContent;
    function filter() {
        const term = search.value.trim().toLowerCase();
        const selected = filters.querySelector('[aria-pressed=true]').textContent;
        for (const card of cards) {
            card.hidden = (selected !== 'All' && category(card) !== selected) ||
                !card.textContent.toLowerCase().includes(term);
        }
        catalog.querySelector('[role=status]').hidden = cards.some(card => !card.hidden);
    }
    for (const label of ['All', ...new Set(cards.map(category))]) {
        const button = element('button', label);
        button.setAttribute('aria-pressed', String(label === 'All'));
        button.onclick = () => {
            for (const b of filters.children) b.setAttribute('aria-pressed', String(b === button));
            filter();
        };
        filters.append(button);
    }
    search.oninput = filter;
    filter();
} else {
    search.remove();
    document.querySelectorAll('.snippet code').forEach(highlight);
}
