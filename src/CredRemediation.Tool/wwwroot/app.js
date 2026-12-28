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

// A menu closes when something in it (unless it is a form), or anything outside it, is clicked, and on Escape.
(() => {
    const close = keep => document.querySelectorAll('details.menu[open]').forEach(m => { if (m !== keep) m.open = false; });
    document.addEventListener('click', e => close(e.target.closest('summary')?.parentElement ?? e.target.closest('details.menu.form')));
    document.addEventListener('keydown', e => { if (e.key === 'Escape') close(); });
})();

// The message while the program behind the page is gone. Its text is in Reconnect.razor.
(() => {
    const modal = document.getElementById('components-reconnect-modal'), status = document.getElementById('reconnect-status');
    if (!modal) return;
    let back = false;
    // A new run answers, but not to this page's old link.
    const probe = async () => {
        try { back = (await fetch('favicon.svg', { cache: 'no-store' })).status === 401; } catch { back = false; }
        if (back) status.textContent = 'The viewer runs again. Open the new link it printed.';
    };
    modal.addEventListener('components-reconnect-state-changed', e => {
        const { state, secondsToNextAttempt: seconds } = e.detail;
        if (state === 'show') { back = false; status.textContent = 'Trying to rejoin...'; }
        else if (state === 'retrying' && !back) {
            status.textContent = seconds > 0 ? `Trying to rejoin again in ${seconds} ${seconds === 1 ? 'second' : 'seconds'}...` : 'Trying to rejoin...';
            if (!seconds) probe();
        }
        else if (state === 'failed') { if (!back) status.textContent = "It couldn't be reached."; probe(); }
        else if (state === 'rejected') location.reload(); // the same run, which no longer has this page
        else if (state === 'paused' || state === 'resume-failed') status.textContent = 'This page was paused. Try again to load it anew.';
    });
    // Loading anew only works while something answers: otherwise the browser's error page would replace the command.
    document.getElementById('reconnect-retry').addEventListener('click', async () => {
        status.textContent = 'Trying...';
        try {
            const answer = await fetch('favicon.svg', { cache: 'no-store' });
            if (answer.ok) location.reload(); else await probe();
        } catch { status.textContent = "It still can't be reached."; }
    });
    document.getElementById('reconnect-copy')?.addEventListener('click', async e => {
        const command = document.getElementById('reconnect-command');
        try { await navigator.clipboard.writeText(command.textContent); e.target.textContent = 'Copied'; }
        catch { getSelection().selectAllChildren(command); e.target.textContent = 'Selected: press Ctrl+C'; }
        setTimeout(() => e.target.textContent = 'Copy command', 2500);
    });
})();
