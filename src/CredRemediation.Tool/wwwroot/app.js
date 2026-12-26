// Opens the tab of a panel. This runs inside the click itself, because browsers block tabs that are opened later.
(() => {
    const open = panel => {
        const list = document.querySelector('[data-list]');
        if (!list) return;
        const url = new URL(`${panel.toLowerCase()}/${list.dataset.list}`, document.baseURI).href;
        const tab = window.open('', `credrem-${panel}-${list.dataset.list}`); // finds the tab when it is already there
        if (!tab) { alert('The browser blocked the new tab. Allow pop-ups for this page, then try again.'); return; }
        if (!list.dataset.away.split(' ').includes(panel)) tab.location.href = url;
        tab.focus();
    };
    document.addEventListener('click', e => { const b = e.target.closest('[data-pop-out]'); if (b) open(b.dataset.popOut); });
    document.addEventListener('dblclick', e => {
        const row = e.target.closest('tr[data-credential], tr[data-host]');
        if (!row || e.target.closest('button, input, a, .check') ) return;
        getSelection().removeAllRanges(); // a double-click also selects a word
        open('Details');
    });
    window.credrem = {
        popOut: open,
        // The same after a reload, so an open details tab keeps following this list.
        listId(fresh) {
            try {
                const id = sessionStorage.getItem('credrem.list') || fresh;
                sessionStorage.setItem('credrem.list', id);
                return id;
            } catch { return fresh; }
        },
        // Asks where to save when the browser can; otherwise it goes where the browser's downloads go. False when the person cancelled.
        async save(name, stream) {
            const blob = new Blob([await stream.arrayBuffer()], { type: 'application/octet-stream' });
            if (window.showSaveFilePicker) {
                try {
                    const file = await (await showSaveFilePicker({ suggestedName: name })).createWritable();
                    await file.write(blob);
                    await file.close();
                    return true;
                } catch (e) { if (e.name === 'AbortError') return false; } // not allowed here: download it
            }
            const a = document.createElement('a');
            a.href = URL.createObjectURL(blob);
            a.download = name;
            a.click();
            setTimeout(() => URL.revokeObjectURL(a.href), 10000);
            return true;
        },
        close() { window.close(); },
    };
})();

// A menu closes when something in it, or anything outside it, is clicked, and on Escape.
(() => {
    const close = keep => document.querySelectorAll('details.menu[open]').forEach(m => { if (m !== keep) m.open = false; });
    document.addEventListener('click', e => close(e.target.closest('summary')?.parentElement));
    document.addEventListener('keydown', e => { if (e.key === 'Escape') close(); });
})();
