// The vehicle page's History tab (`_vehicle_history.html`).
//
// Raw series are drawn as a step line broken at `null` gaps; daily values
// (`[day, mean, min, max]`) as the mean with a min/max band. Units follow the
// profile (km → mi, °C → °F). CSP build of Alpine: handlers take no arguments, and
// the Chart instance lives outside the reactive object (Chart.js breaks when proxied).
(function () {
    'use strict';

    const KM_TO_MI = 0.621371;
    const RANGES = { '24h': 24 * 3600e3, '7d': 7 * 86400e3, '30d': 30 * 86400e3, '1y': 365 * 86400e3 };
    const GROUP_ORDER = ['battery', 'aux', 'climate', 'vehicle'];
    // One accent per group: the dot in the picker, the selected item and the line.
    // Class strings are spelled out in full, Tailwind scans this file for them.
    const GROUP_STYLE = {
        battery: { rgb: '0, 198, 255', dot: 'bg-neon-blue',
                   on: 'bg-neon-blue/15 text-neon-blue border-neon-blue/60 lg:border-neon-blue font-medium' },
        aux: { rgb: '250, 204, 21', dot: 'bg-yellow-400',
               on: 'bg-yellow-400/15 text-yellow-300 border-yellow-400/60 lg:border-yellow-400 font-medium' },
        climate: { rgb: '251, 146, 60', dot: 'bg-orange-400',
                   on: 'bg-orange-400/15 text-orange-300 border-orange-400/60 lg:border-orange-400 font-medium' },
        vehicle: { rgb: '167, 139, 250', dot: 'bg-violet-400',
                   on: 'bg-violet-400/15 text-violet-300 border-violet-400/60 lg:border-violet-400 font-medium' },
    };
    const CHIP_OFF = 'text-text-secondary border-border-color/70 lg:border-transparent hover:bg-white/5 hover:text-text-primary';
    const RANGE_ON = 'bg-card-bg text-text-primary shadow ring-1 ring-border-color';
    const RANGE_OFF = 'text-text-secondary hover:text-text-primary';
    const GRID = 'rgba(48, 54, 61, 0.6)';
    const TICK = '#8b949e';

    function styleOf(group) { return GROUP_STYLE[group] || GROUP_STYLE.battery; }

    // A dashed vertical line under the tooltip.
    const crosshair = {
        id: 'ovmsCrosshair',
        afterDatasetsDraw(c) {
            const active = c.tooltip && c.tooltip.getActiveElements ? c.tooltip.getActiveElements() : [];
            if (!active || !active.length) return;
            const x = active[0].element.x;
            const { top, bottom } = c.chartArea;
            const ctx = c.ctx;
            ctx.save();
            ctx.strokeStyle = 'rgba(139, 148, 158, 0.55)';
            ctx.lineWidth = 1;
            ctx.setLineDash([4, 4]);
            ctx.beginPath();
            ctx.moveTo(x, top);
            ctx.lineTo(x, bottom);
            ctx.stroke();
            ctx.restore();
        },
    };

    function readConfig() {
        const el = document.getElementById('metric-history-config');
        if (!el) return null;
        try { return JSON.parse(el.textContent); } catch (e) { return null; }
    }

    // value in the server's unit → { value, unit } in the profile's
    function converter(unit, imperial) {
        if (imperial && unit === 'km') return { unit: 'mi', f: (v) => v * KM_TO_MI };
        if (imperial && unit === '°C') return { unit: '°F', f: (v) => v * 9 / 5 + 32 };
        return { unit, f: (v) => v };
    }

    function digitsFor(unit) {
        if (unit === 'V') return 2;
        if (unit === 'km' || unit === 'mi') return 0;
        return 1;
    }

    document.addEventListener('alpine:init', () => {
        Alpine.data('metricHistory', () => {
            let chart = null;
            let requestSeq = 0;
            let cfg = null;
            let catalog = [];

            return {
                groups: [],
                ranges: [],
                metric: null,
                range: '24h',
                showPicker: false,
                showNothingRecorded: false,
                showRecordingOff: false,
                showLoading: false,
                showEmpty: false,
                showError: false,
                showStats: false,
                showDailyNote: false,
                showUnit: false,
                showResolution: false,
                errorText: '',
                metricLabel: '',
                metricUnit: '',
                resolutionText: '',
                accentDotClass: '',
                latestText: '–',
                latestSubText: '',
                minText: '–',
                minSubText: '',
                maxText: '–',
                maxSubText: '',
                changeText: '–',
                changeSubText: '',
                statsClass: '',
                chartBoxClass: '',

                async init() {
                    cfg = readConfig();
                    if (!cfg) return;
                    this.buildRanges();
                    try {
                        const response = await fetch(`/api/v1/vehicles/${encodeURIComponent(cfg.vehicleId)}/history`,
                            { credentials: 'include' });
                        if (!response.ok) throw new Error(String(response.status));
                        const body = await response.json();
                        catalog = (body.metrics || []).filter((m) => m.recorded);
                        // Off: say so, and show what was recorded before.
                        this.showRecordingOff = body.recording === false && body.enabled !== false;
                    } catch (e) {
                        this.showPicker = true;
                        this.fail(e.message);
                        return;
                    }
                    if (catalog.length === 0) {
                        this.showNothingRecorded = !this.showRecordingOff;
                        return;
                    }
                    const preferred = catalog.find((m) => m.key === 'v.b.soc') || catalog[0];
                    this.metric = preferred.key;
                    this.buildGroups();
                    this.showPicker = true;
                    this.load();
                },

                destroy() {
                    requestSeq++;
                    if (chart) { chart.destroy(); chart = null; }
                },

                buildGroups() {
                    const labels = cfg.labels.metrics || {};
                    const groupLabels = cfg.labels.groups || {};
                    this.groups = GROUP_ORDER
                        .map((g) => ({
                            key: g,
                            label: groupLabels[g] || g,
                            dotCls: styleOf(g).dot,
                            items: catalog.filter((m) => m.group === g).map((m) => ({
                                key: m.key,
                                label: labels[m.key] || m.key,
                                cls: m.key === this.metric ? styleOf(g).on : CHIP_OFF,
                                pressed: m.key === this.metric ? 'true' : 'false',
                            })),
                        }))
                        .filter((g) => g.items.length > 0);
                    const current = catalog.find((m) => m.key === this.metric);
                    this.metricLabel = labels[this.metric] || this.metric || '';
                    this.accentDotClass = styleOf(current && current.group).dot;
                },

                buildRanges() {
                    const labels = cfg.labels.ranges || {};
                    this.ranges = Object.keys(RANGES).map((key) => ({
                        key, label: labels[key] || key,
                        cls: key === this.range ? RANGE_ON : RANGE_OFF,
                        pressed: key === this.range ? 'true' : 'false',
                    }));
                },

                selectMetric(event) {
                    const key = event.currentTarget.dataset.metric;
                    if (!key || key === this.metric) return;
                    this.metric = key;
                    this.buildGroups();
                    this.load();
                },

                selectRange(event) {
                    const key = event.currentTarget.dataset.range;
                    if (!key || key === this.range || !RANGES[key]) return;
                    this.range = key;
                    this.buildRanges();
                    this.load();
                },

                fail(status) {
                    this.showLoading = false;
                    this.showEmpty = false;
                    this.showStats = false;
                    this.statsClass = 'opacity-40';
                    this.showError = true;
                    this.errorText = (cfg.labels.loadFailed || '%(status)s').replace('%(status)s', status || '?');
                },

                async load() {
                    const seq = ++requestSeq;
                    const to = new Date();
                    const from = new Date(to.getTime() - RANGES[this.range]);
                    this.showLoading = true;
                    this.showError = false;
                    this.showEmpty = false;
                    this.chartBoxClass = 'opacity-60';
                    const params = new URLSearchParams({ from: from.toISOString(), to: to.toISOString(), max_points: '600' });
                    let body;
                    try {
                        const response = await fetch(
                            `/api/v1/vehicles/${encodeURIComponent(cfg.vehicleId)}/history/${encodeURIComponent(this.metric)}?${params}`,
                            { credentials: 'include' });
                        if (seq !== requestSeq) return;
                        if (!response.ok) { this.chartBoxClass = ''; this.fail(String(response.status)); return; }
                        body = await response.json();
                    } catch (e) {
                        if (seq !== requestSeq) return;
                        this.chartBoxClass = '';
                        this.fail('network');
                        return;
                    }
                    if (seq !== requestSeq) return;
                    this.chartBoxClass = '';
                    this.showLoading = false;
                    this.render(body, from, to);
                },

                render(body, from, to) {
                    const conv = converter(body.unit, !!cfg.imperial);
                    const digits = digitsFor(conv.unit);
                    const daily = body.resolution === 'daily';
                    const points = body.points || [];
                    const label = (cfg.labels.metrics || {})[this.metric] || this.metric;
                    const number = (v) => v.toLocaleString(cfg.lang || undefined, { minimumFractionDigits: digits, maximumFractionDigits: digits });
                    const format = (v) => `${number(v)} ${conv.unit}`.trim();
                    const entry = catalog.find((m) => m.key === this.metric);
                    const accent = styleOf(entry && entry.group).rgb;
                    const line = `rgb(${accent})`;
                    this.metricUnit = conv.unit || '';
                    this.showUnit = !!conv.unit;
                    this.resolutionText = daily ? (cfg.labels.dailyValues || '') : (cfg.labels.rawValues || '');
                    this.showResolution = !!this.resolutionText;

                    const value = (raw) => (raw === null || raw === undefined ? null : conv.f(raw));
                    // A day is the owner's calendar day in `body.timezone`; its point
                    // sits at noon there, the middle of the span it stands for.
                    const dayZone = body.timezone || cfg.timezone || 'UTC';
                    const noonOf = (day) => {
                        const L = window.luxon;
                        const t = L ? L.DateTime.fromISO(`${day}T12:00:00`, { zone: dayZone }) : null;
                        return t && t.isValid ? t.toMillis() : new Date(`${day}T12:00:00Z`).getTime();
                    };
                    const xOf = (p) => (daily ? noonOf(p[0]) : new Date(p[0]).getTime());

                    const main = points.map((p) => ({ x: xOf(p), y: value(p[1]) }));
                    const real = main.filter((p) => p.y !== null);
                    this.showEmpty = real.length === 0;
                    this.showDailyNote = daily && real.length > 0;
                    this.showStats = real.length > 0;
                    this.statsClass = real.length > 0 ? '' : 'opacity-40';
                    const whenText = (x) => {
                        const opts = daily
                            ? { dateStyle: 'medium', timeZone: dayZone }
                            : { dateStyle: 'short', timeStyle: 'short', timeZone: cfg.timezone || undefined };
                        const d = new Date(x);
                        try { return d.toLocaleString(cfg.lang || undefined, opts); } catch (e) { return d.toLocaleString(); }
                    };
                    if (real.length > 0) {
                        // [value, x] of the extremes, so each tile can say when it was.
                        const lows = daily
                            ? points.filter((p) => p[2] !== null).map((p) => [value(p[2]), xOf(p)])
                            : real.map((p) => [p.y, p.x]);
                        const highs = daily
                            ? points.filter((p) => p[3] !== null).map((p) => [value(p[3]), xOf(p)])
                            : real.map((p) => [p.y, p.x]);
                        const low = lows.reduce((a, b) => (b[0] < a[0] ? b : a));
                        const high = highs.reduce((a, b) => (b[0] > a[0] ? b : a));
                        const last = real[real.length - 1];
                        // The first point may carry the reading before `from` (`entered_at`).
                        const firstX = (!daily && body.entered_at && real[0] === main[0]) ? new Date(body.entered_at).getTime() : real[0].x;
                        this.latestText = format(last.y);
                        this.latestSubText = whenText(last === real[0] ? firstX : last.x);
                        this.minText = format(low[0]);
                        this.minSubText = whenText(low[1] === real[0].x ? firstX : low[1]);
                        this.maxText = format(high[0]);
                        this.maxSubText = whenText(high[1] === real[0].x ? firstX : high[1]);
                        const delta = last.y - real[0].y;
                        const rounded = Number(number(Math.abs(delta)).replace(/[^0-9]/g, '')) === 0;
                        this.changeText = rounded ? format(0) : `${delta > 0 ? '+' : '−'}${format(Math.abs(delta))}`;
                        this.changeSubText = cfg.labels.inPeriod || '';
                    } else {
                        this.latestText = this.minText = this.maxText = this.changeText = '–';
                        this.latestSubText = this.minSubText = this.maxSubText = this.changeSubText = '';
                    }

                    // Carry the latest value to "now" while the vehicle is still heard;
                    // its tooltip names the reading it repeats (`heldFrom`).
                    let heldIndex = -1;
                    let heldFrom = null;
                    if (!daily && main.length > 0) {
                        const last = main[main.length - 1];
                        const gapMs = (body.gap_seconds || 0) * 1000;
                        if (last.y !== null && to.getTime() - last.x <= gapMs) {
                            heldFrom = last.x;
                            main.push({ x: to.getTime(), y: last.y });
                            heldIndex = main.length - 1;
                        }
                    }

                    // A run between gaps too short to be visible as a line gets a dot.
                    const minSpan = (to.getTime() - from.getTime()) * 0.005;
                    const isolated = main.map(() => false);
                    let runStart = -1;
                    for (let i = 0; i <= main.length; i++) {
                        const isValue = i < main.length && main[i].y !== null;
                        if (isValue) { if (runStart < 0) runStart = i; continue; }
                        if (runStart >= 0 && main[i - 1].x - main[runStart].x <= (daily ? 0 : minSpan)) {
                            isolated[i - 1] = true;
                        }
                        runStart = -1;
                    }
                    const dot = (ctx) => (isolated[ctx.dataIndex] ? 3 : 0);
                    // Fill under the line, fading towards the bottom of the plot.
                    const fade = (ctx) => {
                        const area = ctx.chart.chartArea;
                        if (!area) return `rgba(${accent}, 0.12)`;
                        const g = ctx.chart.ctx.createLinearGradient(0, area.top, 0, area.bottom);
                        g.addColorStop(0, `rgba(${accent}, 0.30)`);
                        g.addColorStop(1, `rgba(${accent}, 0.0)`);
                        return g;
                    };
                    const pointStyle = {
                        pointBackgroundColor: line,
                        pointBorderColor: line,
                        pointHoverRadius: 5,
                        pointHoverBackgroundColor: line,
                        pointHoverBorderColor: '#0d1117',
                        pointHoverBorderWidth: 2,
                    };

                    const datasets = daily ? [
                        { label: cfg.labels.min || 'min', data: points.map((p) => ({ x: xOf(p), y: value(p[2]) })),
                          borderWidth: 0, pointRadius: 0, pointHoverRadius: 0, fill: false, spanGaps: false },
                        { label: cfg.labels.max || 'max', data: points.map((p) => ({ x: xOf(p), y: value(p[3]) })),
                          borderWidth: 0, pointRadius: 0, pointHoverRadius: 0, backgroundColor: `rgba(${accent}, 0.16)`,
                          fill: '-1', spanGaps: false },
                        { label: `${label} (${cfg.labels.mean || 'mean'})`, data: main,
                          borderColor: line, borderWidth: 2, pointRadius: dot, ...pointStyle,
                          spanGaps: false, tension: 0.25, cubicInterpolationMode: 'monotone' },
                    ] : [
                        { label, data: main, borderColor: line, backgroundColor: fade, fill: 'start', borderWidth: 2,
                          pointRadius: dot, pointHitRadius: 6, ...pointStyle, stepped: 'before', spanGaps: false },
                    ];

                    const options = {
                        parsing: false,
                        normalized: true,
                        animation: false,
                        responsive: true,
                        maintainAspectRatio: false,
                        interaction: { mode: 'nearest', axis: 'x', intersect: false },
                        scales: {
                            x: {
                                type: 'time',
                                // Per scale: a top-level `adapters` is ignored.
                                adapters: { date: { zone: cfg.timezone || undefined, locale: cfg.lang || undefined } },
                                min: from.getTime(),
                                max: to.getTime(),
                                time: { unit: daily ? 'month' : (this.range === '24h' ? 'hour' : 'day'),
                                        // Luxon's localized short time: 22:00 in German, 10:00 PM in English.
                                        displayFormats: { hour: 't' } },
                                grid: { display: false },
                                border: { color: GRID },
                                ticks: { color: TICK, maxRotation: 0, autoSkip: true, autoSkipPadding: 16, font: { size: 11 } },
                            },
                            y: {
                                grace: '5%',
                                grid: { color: GRID, drawTicks: false },
                                border: { display: false, dash: [3, 4] },
                                ticks: { color: TICK, padding: 8, maxTicksLimit: 6, font: { size: 11 },
                                         callback: (v) => `${Number(v).toLocaleString(cfg.lang || undefined)} ${conv.unit}`.trim() },
                            },
                        },
                        plugins: {
                            legend: { display: false },
                            tooltip: {
                                backgroundColor: 'rgba(13, 17, 23, 0.95)',
                                borderColor: '#30363d',
                                borderWidth: 1,
                                cornerRadius: 8,
                                padding: 10,
                                displayColors: false,
                                titleColor: TICK,
                                titleFont: { size: 11, weight: 'normal' },
                                bodyColor: '#c9d1d9',
                                bodyFont: { size: 14, weight: '600' },
                                caretSize: 0,
                                filter: (item) => !daily || item.datasetIndex === 2,
                                callbacks: {
                                    title: (items) => {
                                        if (!items.length) return '';
                                        const held = !daily && items[0].dataIndex === heldIndex;
                                        // The first point may carry the reading before `from`.
                                        const entered = !daily && items[0].dataIndex === 0 && body.entered_at;
                                        const d = new Date(held ? heldFrom : (entered ? body.entered_at : items[0].parsed.x));
                                        const opts = daily
                                            ? { dateStyle: 'medium', timeZone: dayZone }
                                            : { dateStyle: 'medium', timeStyle: 'short', timeZone: cfg.timezone || undefined };
                                        try { return d.toLocaleString(cfg.lang || undefined, opts); } catch (e) { return d.toLocaleString(); }
                                    },
                                    label: (ctx) => (ctx.parsed.y === null ? '' : format(ctx.parsed.y)),
                                    afterLabel: (ctx) => {
                                        if (!daily || ctx.datasetIndex !== 2) return '';
                                        const p = points[ctx.dataIndex];
                                        if (!p || p[2] === null || p[3] === null) return '';
                                        return `${cfg.labels.min || 'min'} ${format(value(p[2]))} · ${cfg.labels.max || 'max'} ${format(value(p[3]))}`;
                                    },
                                },
                            },
                        },
                    };

                    if (chart) chart.destroy();
                    chart = new Chart(this.$refs.canvas, { type: 'line', data: { datasets }, options, plugins: [crosshair] });
                },
            };
        });
    });
})();
