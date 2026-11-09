"""Vehicle terminal ↑/↓ history, favorites edit mode and the statistics bar chart;
the page's own functions run under node (skipped without node)."""

import json
import shutil
import subprocess

import pytest

from tests.test_vehicle_events_web import (  # noqa: F401 — fixtures
    _clean, _extract, _login, _main_script, _make_user, _make_vehicle, _page, _schema, client, db,
)

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def _run(html: str, body: str):
    script = _main_script(html)
    helpers = _extract(script, "const TERMINAL_HISTORY_KEY", "function createStatsState")
    history = _extract(script, "// --- command history", "handleCommandInput(event)")
    program = f"""
        const store = {{}};
        const localStorage = {{
            getItem: (k) => (k in store ? store[k] : null),
            setItem: (k, v) => {{ store[k] = String(v); }},
            removeItem: (k) => {{ delete store[k]; }},
        }};
        const vehicleDetailConfig = {{ liveView: {{ lang: 'en' }} }};
        {helpers}
        function terminal() {{
            return {{
                sentCommandHistory: [], sentCommandHistoryIndex: -1, sentCommandDraft: '',
                currentCommand: '', $refs: {{}}, $nextTick: (fn) => fn(),
                refreshTerminalUi() {{}},
                {history}
            }};
        }}
        const out = (() => {{ {body} }})();
        console.log(JSON.stringify(out));
    """
    result = subprocess.run(["node", "-e", program], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout.strip().splitlines()[-1])


@pytest.fixture
def page(client, db):  # noqa: F811 — the imported fixtures, requested by name
    user = _make_user(db)
    _make_vehicle(db, user)
    _login(client)
    return _page(client), user.id


@needs_node
def test_a_command_sent_again_moves_to_the_top(page):
    html, _ = page
    result = _run(html, """
        const t = terminal();
        ['metrics list', 'stat', 'charge status'].forEach((c) => t.rememberCommand(c));
        t.rememberCommand('stat');
        t.showPreviousCommand();
        return { history: t.sentCommandHistory, recalled: t.currentCommand };
    """)
    assert result["history"] == ["stat", "charge status", "metrics list"]
    assert result["recalled"] == "stat"


@needs_node
def test_the_typed_line_comes_back_past_the_newest(page):
    html, _ = page
    result = _run(html, """
        const t = terminal();
        t.rememberCommand('one'); t.rememberCommand('two');
        t.currentCommand = 'half typ';
        t.showPreviousCommand(); const a = t.currentCommand;
        t.showPreviousCommand(); const b = t.currentCommand;
        t.showPreviousCommand(); const c = t.currentCommand;
        t.showNextCommand(); const d = t.currentCommand;
        t.showNextCommand(); const e = t.currentCommand;
        t.showNextCommand(); const f = t.currentCommand;
        return [a, b, c, d, e, f];
    """)
    assert result == ["two", "one", "one", "two", "half typ", "half typ"]


@needs_node
def test_the_history_survives_a_reload_per_account(page):
    html, user_id = page
    result = _run(html, """
        const t = terminal();
        for (let i = 0; i < TERMINAL_HISTORY_MAX + 5; i++) t.rememberCommand(`cmd ${i}`);
        const fresh = terminal(); fresh.restoreCommandHistory();
        const keys = Object.keys(store);
        const length = fresh.sentCommandHistory.length, newest = fresh.sentCommandHistory[0];
        fresh.clearCommandHistory();
        const cleared = terminal(); cleared.restoreCommandHistory();
        store[TERMINAL_HISTORY_KEY] = '{not json';
        const damaged = terminal(); damaged.restoreCommandHistory();
        return { keys, length, newest,
                 cleared: cleared.sentCommandHistory.length, damaged: damaged.sentCommandHistory.length };
    """)
    assert result["keys"] == [f"terminal-command-history:{user_id}"]
    assert result["length"] == 100
    assert result["newest"] == "cmd 104"
    assert result["cleared"] == 0
    assert result["damaged"] == 0


@needs_node
def test_the_chart_scale_ends_on_a_round_number(page):
    html, _ = page
    result = _run(html, """
        const items = [229, 82, 663, 0].map((v) => ({ v }));
        const chart = buildBarChart(items, {
            value: (i) => i.v, valueText: (i) => String(i.v), labelText: () => twoLineLabel('Okt. 2026'),
            tickText: (v) => formatAxisNumber(v), averageText: (v) => formatAxisNumber(v),
        });
        applyBarChartSelection(chart, 2);
        return chart;
    """)
    assert [t["text"] for t in result["ticks"]] == ["0", "200", "400", "600", "800"]
    assert result["bars"][2]["barStyle"] == {"height": f"{663 / 800 * 100}%"}
    assert result["bars"][3]["barStyle"] == {"height": "0%"}
    assert result["bars"][0]["labelText"] == "Okt.\n2026"
    assert result["averageText"] == "244"
    assert "shadow-neon-glow-blue" in result["bars"][2]["barClass"]
    assert result["bars"][2]["valueClass"] == "opacity-100"
    assert "/15" in result["bars"][0]["barClass"]


@needs_node
def test_an_empty_chart_says_so(page):
    html, _ = page
    result = _run(html, """
        return buildBarChart([], { value: () => 0 });
    """)
    assert result["noBars"] and not result["hasBars"]


def test_the_favorite_delete_button_exists_only_in_edit_mode(page):
    html, _ = page
    chip_delete = html[html.index('@click.stop="deleteFavorite"') - 200:html.index('@click.stop="deleteFavorite"')]
    assert 'x-show="favoritesUi.editMode"' in chip_delete
    script = _main_script(html)
    delete = _extract(script, "async deleteFavorite(event) {", "appendCommandLine(")
    assert "if (!this.favoritesUi.editMode) return;" in delete
    refresh = _extract(script, "refreshFavoritesUi() {", "openSaveFavoriteForm()")
    assert "ui.sendDisabled = ui.editMode ||" in refresh
