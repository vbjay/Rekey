// The docking area: views as tabs, and panels beside them, among them, floating over them, hidden at the edge, or in a browser tab of their own.
// Blazor draws each part inside its own [data-part] element and never moves those; this only puts them where they belong.
(() => {
    const side = { Allowed: 'left', Linking: 'left', Azure: 'left', Aws: 'left', Project: 'left', Start: 'right', Details: 'right', Remediation: 'right' }, key = 'rekey.layout.6', titles = {};
    // Of the tabs: the steps of Getting started, from left to right. The desktop viewer's WalkThrough has the same.
    const order = ['Start', 'Allowed', 'Hosts', 'Credentials', 'Details', 'Linking', 'Groups', 'Azure', 'Aws', 'Remediation', 'Project'], panels = order.filter(n => side[n]);
    // In front at the start, of the views and of the right side.
    const front = names => names.find(n => n === 'Credentials' || n === 'Details') || names[0];
    let api, area, net, away = [], before = {}, hidden = [], tucked = new Set(), settling = new Set(), widths = {}, quiet = false, told = '';
    const narrow = () => innerWidth <= 820;
    const parts = {};
    const views = () => order.filter(n => parts[n] && !side[n]);
    const isTab = name => api.getPanel(name)?.group.panels.some(p => views().includes(p.id)) ?? false;

    // Without news from the server while it works, and with it afterwards.
    const change = f => { quiet = true; try { f(); } finally { quiet = false; } report(); };

    const icon = name => [...area.querySelectorAll(`[data-icon="${name}"] svg`)].map(s => s.cloneNode(true));
    const title = name => titles[name] || parts[name].dataset.title || name;
    const beside = name => api.getPanel(name)?.group.api.location.type === 'grid' && !isTab(name);

    const add = (name, where, inactive) => {
        const options = { id: name, title: title(name), component: name, inactive };
        const other = panels.find(p => p !== name && side[p] === side[name] && beside(p));
        if (where === 'tab' || narrow()) options.position = { referencePanel: views().find(v => api.getPanel(v)), direction: 'within' };
        else if (other) options.position = { referencePanel: other, direction: 'within' };
        else { options.position = { direction: side[name] }; options.initialWidth = side[name] === 'left' ? 360 : Math.round((area.clientWidth - 360) * .44); }
        // In the usual order, also when they come back one by one.
        const among = options.position.referencePanel && api.getPanel(options.position.referencePanel).group.panels;
        if (among) { const next = among.findIndex(p => order.indexOf(p.id) > order.indexOf(name)); if (next >= 0) options.position.index = next; }
        api.addPanel(options);
    };
    const addView = (name, inactive) => {
        const other = views().find(v => v !== name && api.getPanel(v));
        api.addPanel({ id: name, title: title(name), component: name, inactive, ...(other && { position: { referencePanel: other, direction: 'within' } }) });
    };

    // Every panel in the same kind of place, those in browser tabs too once they come back; some of them hidden at the edge.
    const arrange = (where, hide = []) => {
        const view = views().find(v => api.getPanel(v)?.api.isVisible) || front(views());
        api.clear();
        hidden = [];
        panels.forEach(p => { before[p] = where; });
        [tucked, settling] = [new Set(hide), new Set(away)];
        views().forEach((v, i) => addView(v, i > 0));
        const here = panels.filter(p => !away.includes(p)), seen = new Set();
        here.forEach(p => { add(p, where, narrow() || where === 'tab' || seen.has(side[p])); seen.add(side[p]); });
        if (!narrow() && where !== 'tab') ['left', 'right'].forEach(at => api.getPanel(front(here.filter(p => side[p] === at)))?.api.setActive());
        api.getPanel(view).api.setActive();
        if (narrow() || where === 'tab') return;
        // Each panel added took room from the ones before it.
        const width = Math.min(360, Math.round(area.clientWidth * .28)), group = at => api.getPanel(here.find(p => side[p] === at))?.group;
        group('left')?.api.setSize({ width });
        group('right')?.api.setSize({ width: Math.round((area.clientWidth - width) * .44) });
        group('left')?.api.setSize({ width });
        hidden = here.filter(p => hide.includes(p));
    };
    // At the start Details is open, with the others behind it, or the guide while there is nothing to show details of. The left ones are a click away at the edge.
    const fresh = guide => {
        arrange('side', panels.filter(p => side[p] === 'left'));
        if (guide && !narrow()) uncover('Start', 'Details');
    };
    // Brings a panel to the front if the other one covers it. The active view stays the active one.
    const uncover = (name, by) => {
        const [p, over, now] = [api?.getPanel(name), api?.getPanel(by), api?.activePanel];
        if (!p || !over?.api.isVisible || p.group !== over.group) return;
        p.api.setActive();
        if (now && now.group !== p.group) now.api.setActive();
    };

    // Hides what is beside the views on one side; the names stay at the edge to bring it back.
    const edges = () => {
        hidden = hidden.filter(beside);
        const groups = new Set(hidden.map(n => api.getPanel(n).group));
        // Whatever shares the group is hidden with it.
        hidden = panels.filter(n => groups.has(api.getPanel(n)?.group));
        api.groups.filter(g => g.api.location.type === 'grid' && g.api.isVisible === groups.has(g)).forEach(g => {
            // The list gets the space, and gives it back.
            const list = views().map(v => api.getPanel(v)?.group).find(v => v && v !== g), show = !groups.has(g), at = side[g.panels[0]?.id] || 'left';
            const room = list?.api.width;
            if (!show) widths[at] = g.api.width;
            g.api.setVisible(show);
            const width = widths[at] || 360;
            if (show) g.api.setSize({ width });
            if (list) list.api.setSize({ width: Math.max(200, room + (show ? -width : width)) });
        });
        area.querySelectorAll('[data-rail]').forEach(rail => {
            rail.replaceChildren(...hidden.filter(n => side[n] === rail.dataset.rail).map(n => {
                const b = document.createElement('button');
                b.type = 'button'; b.append(...icon(n), title(n)); b.title = `Show ${title(n)}`; b.onclick = () => rekey.dock.show(n);
                return b;
            }));
        });
    };

    const report = () => {
        if (quiet || !api) return;
        // A part that was closed or lost on the way comes back.
        const lost = [...views(), ...panels].filter(n => !api.getPanel(n) && !away.includes(n));
        if (lost.length) { change(() => lost.forEach(n => panels.includes(n) ? add(n, before[n] || 'side') : addView(n))); return; }
        quiet = true; try { edges(); } finally { quiet = false; }
        panels.forEach(p => { if (api.getPanel(p)) before[p] = isTab(p) ? 'tab' : 'side'; });
        if (!narrow()) try { localStorage.setItem(key, JSON.stringify({ layout: api.toJSON(), before, hidden, widths })); } catch { } // storage blocked: it just isn't remembered
        const open = [...views(), ...panels].filter(n => !hidden.includes(n) && api.getPanel(n)?.api.isVisible).join('|');
        if (open === told) return;
        told = open;
        net.invokeMethodAsync('ShowsAsync', open.split('|')).catch(() => { }); // the connection was closed
    };

    // The ▾ menu of a group, for the panel in front of it.
    const menu = group => {
        const element = document.createElement('div');
        element.className = 'dock-menu';
        const close = e => { if (!element.contains(e.target)) list(false); };
        const list = open => {
            element.querySelector('ul')?.remove();
            button.setAttribute('aria-expanded', open);
            document[open ? 'addEventListener' : 'removeEventListener']('pointerdown', close, true);
            if (!open) return;
            const name = group.activePanel.id, ul = document.createElement('ul');
            const item = (text, go) => {
                const b = document.createElement('button');
                b.type = 'button'; b.textContent = text; b.onclick = () => { list(false); go(); };
                const li = document.createElement('li'); li.append(b); ul.append(li);
            };
            item('Pop out', () => rekey.popOut(name));
            if (isTab(name)) item('Put beside the list', () => place(name, 'side'));
            else item('Open as tab', () => place(name, 'tab'));
            if (group.api.location.type !== 'floating') item('Float here', () => change(() => api.addFloatingGroup(api.getPanel(name), { width: 620, height: Math.min(560, area.clientHeight - 60) })));
            else item('Put back', () => place(name, 'side'));
            if (beside(name) && !narrow()) item('Hide at the edge', () => { hidden.push(name); report(); });
            const box = button.getBoundingClientRect();
            ul.style.top = `${box.bottom + 2}px`; ul.style.right = `${innerWidth - box.right}px`;
            element.append(ul);
            ul.querySelector('button').focus();
        };
        const button = document.createElement('button');
        button.type = 'button'; button.textContent = '▾'; button.title = 'Where this panel is';
        button.setAttribute('aria-label', 'Panel menu'); button.setAttribute('aria-haspopup', 'true');
        button.onclick = () => list(!element.querySelector('ul'));
        element.onkeydown = e => { if (e.key === 'Escape') { list(false); button.focus(); } };
        element.append(button);
        let watch;
        const update = () => { element.hidden = !panels.includes(group.activePanel?.id); };
        return { element, init: p => { watch = p.api.onDidActivePanelChange ? p.api.onDidActivePanelChange(update) : group.api.onDidActivePanelChange(update); update(); }, dispose: () => { list(false); watch?.dispose(); } };
    };

    // As the library's own tab, without the button to close it, and with an icon if the panel has one.
    const tab = o => {
        const element = document.createElement('div'), text = document.createElement('div');
        element.className = 'dv-default-tab'; text.className = 'dv-default-tab-content';
        element.append(text);
        const draw = name => text.replaceChildren(...icon(o.id), name ?? '');
        let watch;
        return { element, init: p => { draw(p.title); watch = p.api.onDidTitleChange(e => draw(e.title)); }, dispose: () => watch?.dispose() };
    };

    const place = (name, where) => change(() => {
        const p = api.getPanel(name);
        if (p) api.removePanel(p);
        add(name, where);
        api.getPanel(name).api.setActive();
    });

    window.rekey.dock = {
        start(element, dotnet, popped, guide) {
            [area, net, away, told] = [element, dotnet, popped, ''];
            area.querySelectorAll('[data-part]').forEach(e => { parts[e.dataset.part] = e; });
            const host = area.querySelector('[data-dock]');
            api = window['dockview-core'].createDockview(host, {
                createComponent: o => {
                    const element = document.createElement('div');
                    element.className = 'dock-part';
                    return { element, init: () => element.append(parts[o.name]), dispose: () => { if (element.contains(parts[o.name])) area.querySelector('[data-stock]').append(parts[o.name]); } };
                },
                createTabComponent: tab,
                defaultTabComponent: 'rekey',
                createRightHeaderActionComponent: menu,
                defaultRenderer: 'always', // a hidden part keeps its scroll position
                disableTabsOverflowList: false,
                theme: { name: 'rekey', className: 'dockview-theme-light rekey-dock' },
            });
            change(() => {
                let kept;
                try { kept = JSON.parse(localStorage.getItem(key)); } catch { }
                before = kept?.before || {};
                hidden = [];
                widths = kept?.widths || {};
                try {
                    if (!kept || narrow()) throw 0;
                    api.fromJSON(kept.layout);
                    hidden = kept.hidden || [];
                    tucked = new Set(hidden);
                    Object.keys(parts).forEach(n => api.getPanel(n)?.api.setTitle(title(n)));
                    away.forEach(n => { const p = api.getPanel(n); if (p) api.removePanel(p); });
                } catch { fresh(guide); } // nothing kept, or by another version
            });
            api.onDidLayoutChange(report);
            api.onDidActivePanelChange(report);
        },
        show(name) {
            const p = api?.getPanel(name);
            if (!p) return;
            if (hidden.includes(name)) { const g = p.group; hidden = hidden.filter(n => api.getPanel(n)?.group !== g); report(); }
            p.api.setActive();
            // With many tabs in a narrow group, the one that was asked for can be out of sight.
            requestAnimationFrame(() => p.group?.element.querySelector('.dv-active-tab')?.scrollIntoView({ block: 'nearest', inline: 'nearest' }));
        },
        title(name, text) { titles[name] = text; api?.getPanel(name)?.api.setTitle(text); },
        // For all panels: 'tab', 'side' or 'hide'.
        all(where, guide) {
            change(() => arrange(where === 'tab' ? 'tab' : 'side', where === 'hide' ? panels : []));
            if (guide) api.getPanel('Start')?.api.setActive(); // nothing to look at yet, so at the first step
        },
        // The ones in browser tabs are about to come back.
        home() { settling = new Set(away); },
        // The panels that are in browser tabs of their own.
        away(names) {
            if (!api || names.join() === away.join()) return;
            const back = away.filter(n => !names.includes(n));
            away = names;
            change(() => {
                names.forEach(n => { const p = api.getPanel(n); if (p) { before[n] = isTab(n) ? 'tab' : 'side'; tucked[hidden.includes(n) ? 'add' : 'delete'](n); api.removePanel(p); } });
                back.filter(n => !api.getPanel(n)).forEach(n => {
                    // Several that come back together don't push each other, or the list, from the front.
                    const settles = settling.delete(n);
                    add(n, before[n] || 'side', settles && before[n] === 'tab');
                    if (settles && beside(n)) api.getPanel(front(panels.filter(p => api.getPanel(p)?.group === api.getPanel(n).group))).api.setActive();
                    // Hidden again if it was, unless that would hide another one with it.
                    if (tucked.has(n) && beside(n) && !narrow() && api.getPanel(n).group.panels.every(p => p.id === n || hidden.includes(p.id))) hidden.push(n);
                });
            });
        },
        both(where, at) {
            const which = panels.filter(n => side[n] === at && !away.includes(n));
            which.forEach(n => place(n, where));
            api.getPanel(front(which))?.api.setActive();
        },
        reset(guide) { change(() => fresh(guide)); },
        uncover,
        stop() { api?.dispose(); api = null; },
    };
})();
