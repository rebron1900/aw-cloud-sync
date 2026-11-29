/* ActivityWatch Cloud r5.0 — webui-v1 application shell.
   Reads only `/api/1/*` (frozen contract, 2026-11-27). No framework, no build,
   no external requests: every asset is a sibling file under /assets/v1/. */
(function () {
  'use strict';

  var Fmt = window.Fmt;
  var Charts = window.Charts;
  var API = '/api/1';
  var TZ = -new Date().getTimezoneOffset(); // minutes east of UTC

  /* ------------------------------------------------------------- helpers */
  function esc(value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function $(selector, root) { return (root || document).querySelector(selector); }
  function $$(selector, root) {
    return Array.prototype.slice.call((root || document).querySelectorAll(selector));
  }
  function pad2(n) { return String(n).padStart(2, '0'); }
  function localDateKey(date) {
    return date.getFullYear() + '-' + pad2(date.getMonth() + 1) + '-' + pad2(date.getDate());
  }

  /** 首次/最近: full date when the window spans more than one local day. */
  function stamp(iso) {
    if (!iso) return '—';
    var window_ = state.window;
    var multi = !window_ || localDateKey(window_.start) !== localDateKey(new Date(window_.end.getTime() - 1));
    return multi ? Fmt.day(iso) + ' ' + Fmt.time(iso) : Fmt.time(iso);
  }
  function startOfDay(date) {
    var copy = new Date(date.getTime());
    copy.setHours(0, 0, 0, 0);
    return copy;
  }
  function addDays(date, days) {
    var copy = new Date(date.getTime());
    copy.setDate(copy.getDate() + days);
    return copy;
  }
  function ns(date) { return String(Math.round(date.getTime() * 1e6)); }
  function query(params) {
    var parts = [];
    for (var key in params) {
      if (!Object.prototype.hasOwnProperty.call(params, key)) continue;
      var value = params[key];
      if (value === null || value === undefined || value === '') continue;
      if (Array.isArray(value)) {
        value.forEach(function (item) {
          if (item !== '' && item != null) {
            parts.push(encodeURIComponent(key) + '=' + encodeURIComponent(item));
          }
        });
      } else {
        parts.push(encodeURIComponent(key) + '=' + encodeURIComponent(value));
      }
    }
    return parts.join('&');
  }
  function debounce(fn, wait) {
    var timer = 0;
    return function () {
      var args = arguments;
      clearTimeout(timer);
      timer = setTimeout(function () { fn.apply(null, args); }, wait);
    };
  }
  function toast(message) {
    var node = $('#toast');
    if (!node) {
      node = document.createElement('div');
      node.id = 'toast';
      node.className = 'toast';
      node.setAttribute('role', 'status');
      document.body.appendChild(node);
    }
    node.textContent = message;
    node.hidden = false;
    clearTimeout(toast._timer);
    toast._timer = setTimeout(function () { node.hidden = true; }, 2200);
  }

  class ApiError extends Error {
    constructor(status, message) {
      super(message);
      this.status = status;
    }
  }

  /* --------------------------------------------------------------- state */
  var PREF_KEY = 'awcs.ui.v1.prefs';
  var state = {
    route: 'overview',
    range: '7d',
    custom: null,
    host: '',
    q: '',
    meta: null,
    tables: {
      apps: { sort: 'duration_desc', offset: 0, limit: 100 },
      titles: { sort: 'duration_desc', offset: 0, limit: 100 },
      events: { sort: 'start_desc', offset: 0, limit: 50, from: null }
    },
    daily: {},     // date -> summary (7-day sparkline cache)
    dailySeries: null,
    requestId: 0
  };

  (function loadPrefs() {
    try {
      var raw = localStorage.getItem(PREF_KEY);
      if (!raw) return;
      var saved = JSON.parse(raw);
      if (['today', 'yesterday', '7d', '30d'].indexOf(saved.range) >= 0) state.range = saved.range;
      if (typeof saved.host === 'string') state.host = saved.host;
      if ([50, 100, 200].indexOf(saved.limit) >= 0) {
        state.tables.apps.limit = saved.limit;
        state.tables.titles.limit = saved.limit;
      }
    } catch (error) { /* a broken preference is not an error worth showing */ }
  })();

  function savePrefs() {
    try {
      localStorage.setItem(PREF_KEY, JSON.stringify({
        range: state.range, host: state.host, limit: state.tables.apps.limit
      }));
    } catch (error) { /* private mode */ }
  }

  /* --------------------------------------------------------------- range */
  function currentWindow() {
    var now = new Date();
    var today = startOfDay(now);
    var window_ = { start: today, end: now, label: '' };
    if (state.range === 'today') {
      window_.label = '今天 00:00 – ' + pad2(now.getHours()) + ':' + pad2(now.getMinutes());
    } else if (state.range === 'yesterday') {
      window_.start = addDays(today, -1); window_.end = today;
      window_.label = '昨天';
    } else if (state.range === '7d') {
      window_.start = addDays(today, -6);
      window_.label = '近 7 天';
    } else if (state.range === '30d') {
      window_.start = addDays(today, -29);
      window_.label = '近 30 天';
    } else if (state.range === 'custom' && state.custom) {
      window_.start = state.custom.start;
      window_.end = state.custom.end;
      window_.label = '自定义';
    }
    window_.text = Fmt.day(window_.start) + ' – ' + Fmt.day(window_.end);
    return window_;
  }

  function rangeParams(window_) {
    return { start: ns(window_.start), end: ns(window_.end) };
  }

  /** Only `/timeseries` and `/summary` take the client offset; report/events
   *  answer with instants, so sending it there is a 400 under the frozen contract. */
  function localParams(window_) {
    return Object.assign(rangeParams(window_), { tz_offset_min: TZ });
  }

  /* ---------------------------------------------------------------- data */
  /**
   * GET a `/api/1` endpoint. A 429 is the server's read-slot budget, not a
   * failure of the query, so it is retried once after a short pause.
   */
  function api(path, params, attempt) {
    var url = API + path + (params ? '?' + query(params) : '');
    var started = performance.now();
    mark('busy');
    return fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(function (response) {
        if (response.status === 401) {
          var next = encodeURIComponent('/');
          location.replace('/login?next=' + next);
          throw new ApiError(401, '会话已过期，正在跳转登录…');
        }
        if (!response.ok) {
          return response.json().catch(function () { return {}; }).then(function (body) {
            var error = new ApiError(response.status,
              (body && (body.message || body.error)) || ('HTTP ' + response.status));
            if (response.status === 429 && !attempt) {
              return new Promise(function (resolve) { setTimeout(resolve, 400); })
                .then(function () { return api(path, params, 1); });
            }
            throw error;
          });
        }
        return response.json().then(function (body) {
          body.__ms = Math.round(performance.now() - started);
          mark('ok');
          return body;
        });
      }, function (error) {
        mark('down');
        throw new ApiError(0, '网络不可达：' + (error && error.message ? error.message : '连接失败'));
      });
  }

  /** Run `fn` over `items` with at most `limit` in flight (the server's read slots). */
  function mapLimit(items, limit, fn) {
    return new Promise(function (resolve, reject) {
      var results = new Array(items.length);
      var next = 0, active = 0, done = 0;
      if (!items.length) { resolve(results); return; }
      function launch() {
        while (active < limit && next < items.length) {
          (function (index) {
            active += 1;
            fn(items[index], index).then(function (value) {
              results[index] = value;
              active -= 1;
              done += 1;
              if (done === items.length) resolve(results);
              else launch();
            }, reject);
          })(next++);
        }
      }
      launch();
    });
  }

  var conn = null;
  function mark(kind) {
    if (!conn) conn = $('#conn');
    if (!conn) return;
    var text = $('#conn-text');
    if (kind === 'busy') { conn.dataset.state = 'busy'; if (text) text.textContent = '查询中'; }
    else if (kind === 'down') { conn.dataset.state = 'down'; if (text) text.textContent = '连接失败'; }
    else { conn.dataset.state = 'ok'; if (text) text.textContent = '已连接'; }
  }

  function loadMeta() {
    return api('/meta').then(function (meta) {
      state.meta = meta;
      var host = $('#host');
      if (host) {
        var options = (meta.hosts || []).map(function (name) {
          return '<option value="' + esc(name) + '"' +
            (name === state.host ? ' selected' : '') + '>' + esc(name) + '</option>';
        });
        host.innerHTML = '<option value="">全部主机</option>' + options.join('');
        host.value = (meta.hosts || []).indexOf(state.host) >= 0 ? state.host : '';
        state.host = host.value;
      }
      return meta;
    });
  }

  function categoriesFor(meta) {
    var mapping = (meta && meta.categories) || {};
    return { kinds: mapping.kinds || {}, apps: mapping.apps || {} };
  }

  function kindOfApp(app, meta) {
    var categories = categoriesFor(meta);
    var category = categories.apps[String(app || '').toLowerCase()];
    if (!category) return { category: null, kind: 'neutral', label: '未分类' };
    return { category: category, kind: categories.kinds[category] || 'neutral', label: category };
  }

  /* --------------------------------------------------------------- table */
  /**
   * cols: [{key, label, num?, sort?, width?, cls?}]
   * rows: [cellHTML, ...] aligned with cols
   */
  function tableHTML(cols, rows, opts) {
    opts = opts || {};
    var sort = opts.sort || '';
    var head = cols.map(function (col) {
      var classes = [];
      if (col.num) classes.push('num');
      if (col.cls) classes.push(col.cls);
      if (col.sort) classes.push('sortable');
      var attrs = ['scope="col"'];
      if (classes.length) attrs.push('class="' + classes.join(' ') + '"');
      if (col.width) attrs.push('style="width:' + col.width + '"');
      if (col.sort) {
        var active = sort === col.sort.asc || sort === col.sort.desc;
        var ascending = sort === col.sort.asc;
        attrs.push('data-sort="' + col.key + '"');
        attrs.push('tabindex="0"');
        attrs.push('aria-sort="' + (active ? (ascending ? 'ascending' : 'descending') : 'none') + '"');
        attrs.push('title="点击排序"');
      }
      var glyph = col.sort
        ? '<span class="sort" aria-hidden="true">' +
          (sort === col.sort.asc ? '▲' : (sort === col.sort.desc ? '▼' : '⇅')) + '</span>'
        : '';
      return '<th ' + attrs.join(' ') + '>' + esc(col.label) + glyph + '</th>';
    }).join('');

    var body = rows.length
      ? rows.map(function (cells, index) {
        return '<tr data-i="' + index + '">' + cells.map(function (cell, cellIndex) {
          var col = cols[cellIndex] || {};
          var cls = (col.num ? 'num' : '') + (col.cls && !col.num ? ' ' + col.cls : '');
          return '<td' + (cls ? ' class="' + cls + '"' : '') + '>' + cell + '</td>';
        }).join('') + '</tr>';
      }).join('')
      : '<tr><td colspan="' + cols.length + '">' + (opts.emptyHTML ||
        '<div class="empty"><strong>没有数据</strong><span class="hint">这个时间范围内没有记录。</span></div>') +
        '</td></tr>';

    var foot = opts.foot
      ? '<tfoot><tr>' + opts.foot.map(function (cell, index) {
        var col = cols[index] || {};
        var cls = (col.num ? 'num' : '');
        return '<td' + (cls ? ' class="' + cls + '"' : '') + '>' + cell + '</td>';
      }).join('') + '</tr></tfoot>'
      : '';

    return '<div class="table-wrap' + (opts.flush === false ? '' : ' flush') + '">' +
      '<table><thead><tr>' + head + '</tr></thead><tbody>' + body + '</tbody>' + foot +
      '</table></div>';
  }

  function skeletonHTML(cols, rows, opts) {
    opts = opts || {};
    var head = cols.map(function (col) {
      return '<th scope="col"' + (col.num ? ' class="num"' : '') + '>' + esc(col.label) + '</th>';
    }).join('');
    var body = '';
    for (var i = 0; i < rows; i++) {
      body += '<tr class="sk-row">' + cols.map(function (col, index) {
        var width = col.num ? 34 + ((i + index) % 3) * 12 : 46 + ((i * 7 + index * 13) % 44);
        return '<td' + (col.num ? ' class="num"' : '') + '><span class="sk" style="width:' +
          width + '%"></span></td>';
      }).join('') + '</tr>';
    }
    return '<div class="table-wrap"><table><thead><tr>' + head + '</tr></thead><tbody>' +
      body + '</tbody></table></div>';
  }

  function shareCell(share) {
    var pct = Math.max(0, Math.min(1, share || 0));
    var width = (pct * 100).toFixed(1);
    return '<span class="share"><span class="track"><span class="fill" style="width:' +
      width + '%"></span></span><span class="pct">' + Fmt.pct(pct) + '</span></span>';
  }

  function kindDot(kind) {
    var colour = Charts.colours.kinds[kind] || Charts.colours.kinds.neutral;
    return '<span class="dot-kind" style="background:' + colour + '" aria-hidden="true"></span>';
  }

  function hostLabel() {
    var hosts = (state.meta && state.meta.hosts) || [];
    if (state.host) return state.host;
    if (hosts.length === 1) return hosts[0];
    if (hosts.length === 0) return '—';
    return '全部主机';
  }

  function errorBanner(error, retry) {
    return '<div class="banner error" role="alert">' +
      '<span>加载失败' + (error && error.status ? '（HTTP ' + esc(error.status) + '）' : '') +
      '：' + esc(error && error.message ? error.message : '未知错误') + '</span>' +
      '<span class="grow"></span>' +
      '<button type="button" class="btn" data-retry="' + esc(retry) + '">重试</button></div>';
  }

  function pageHead(title, sub, actions) {
    return '<div class="page-head"><h1>' + esc(title) + '</h1>' +
      (sub ? '<span class="sub">' + esc(sub) + '</span>' : '') +
      '<span class="grow"></span>' + (actions || '') + '</div>';
  }

  /* ------------------------------------------------------------ overview */
  function renderOverview(window_) {
    var view = $('#view');
    view.innerHTML = pageHead('概览', window_.label + ' · ' + window_.text,
      '<button type="button" class="btn" data-action="reload">刷新</button>') +
      '<div class="grid kpi" id="kpis">' +
      kpiSkeleton('记录时长') + kpiSkeleton('活跃估算') + kpiSkeleton('应用数') + kpiSkeleton('事件数') +
      '</div>' +
      '<div class="grid split" style="margin-top:16px">' +
      cardHTML('一天中的使用分布', '每小时的记录时长', '<div class="chart" id="hour-chart">' +
        '<div class="sk" style="width:100%;height:150px;display:block"></div></div>') +
      cardHTML('分类构成', '按分类汇总的记录时长', '<div id="cat-chart">' +
        '<div class="sk" style="width:100%;height:26px;display:block"></div></div>') +
      '</div>' +
      '<div class="grid two" style="margin-top:16px">' +
      cardHTML('应用 · Top 10', '按记录时长排序', skeletonHTML([
        { label: '应用' }, { label: '时长', num: true }, { label: '事件', num: true },
        { label: '占比', num: true }], 10)) +
      cardHTML('窗口标题 · Top 10', '按记录时长排序', skeletonHTML([
        { label: '标题' }, { label: '时长', num: true }, { label: '事件', num: true },
        { label: '占比', num: true }], 10)) +
      '</div>' +
      '<div class="card" style="margin-top:16px">' +
      '<div class="card-head"><h2>近 7 日</h2><span class="hint">逐日记录时长与活跃估算</span></div>' +
      '<div class="card-body tight" id="daily-table">' + skeletonHTML([
        { label: '日期' }, { label: '记录时长', num: true }, { label: '活跃估算', num: true },
        { label: '应用数', num: true }, { label: '事件数', num: true }, { label: '占比', num: true }], 7) +
      '</div></div>';

    var days = [];
    for (var i = 6; i >= 0; i--) days.push(startOfDay(addDays(startOfDay(new Date()), -i)));

    // Two phases on purpose: the KPIs, charts and rankings paint from one call,
    // the 7-day sparklines and daily table fill in from the per-day summaries.
    api('/summary', Object.assign(localParams(window_), { host: state.host }))
      .then(function (summary) { paintOverview(window_, summary, null); })
      .catch(function (error) {
        var kpis = $('#kpis');
        if (kpis) kpis.innerHTML = '';
        view.insertAdjacentHTML('afterbegin', errorBanner(error, 'overview'));
        var hour = $('#hour-chart');
        if (hour) hour.innerHTML = '<div class="empty">—</div>';
      });

    Promise.all([mapLimit(days, 1, daySummary)])
      .then(function (results) {
        var daily = results[0].filter(Boolean);
        if (!daily.length) return;
        state.dailySeries = daily;
        paintOverview(window_, null, daily);
      })
      .catch(function () { /* the main summary already reported the failure */ });
  }

  function kpiSkeleton(label) {
    return '<div class="card kpi-card"><div class="kpi-label">' + esc(label) + '</div>' +
      '<div class="kpi-value"><span class="sk" style="width:62%;height:24px;display:block"></span></div>' +
      '<div class="kpi-foot"><span class="sk" style="width:44%;height:9px"></span></div></div>';
  }

  function cardHTML(title, hint, body, extra) {
    return '<div class="card">' +
      '<div class="card-head"><h2>' + title + '</h2>' +
      (hint ? '<span class="hint">' + hint + '</span>' : '') +
      '<span class="grow"></span>' + (extra || '') + '</div>' + body + '</div>';
  }

  function daySummary(day) {
    var key = localDateKey(day);
    var isToday = startOfDay(new Date()).getTime() === day.getTime();
    // A finished day does not change: cache it for ten minutes, today for 45 s.
    var ttl = isToday ? 45000 : 600000;
    var cached = state.daily[key];
    if (cached && Date.now() - cached.at < ttl) return Promise.resolve(cached.summary);
    var end = addDays(day, 1);
    if (isToday) end = new Date();
    return api('/summary', {
      start: ns(day), end: ns(end), tz_offset_min: TZ, host: state.host
    }).then(function (summary) {
      state.daily[key] = { at: Date.now(), summary: summary };
      return summary;
    }).catch(function () {
      // One unreadable day must not cost the other six their sparkline point.
      return null;
    });
  }

  function paintOverview(window_, summary, daily) {
    // Whichever phase arrives second uses the other's data: the two requests run
    // in parallel, so a warm cache can resolve the daily series before the main
    // summary. Keep the last series so a route revisit does not lose it.
    if (daily) state.dailySeries = daily;
    else daily = state.dailySeries;
    function kpi(label, value, unit, spark, footNote, badge) {
      return '<div class="card kpi-card">' +
        '<div class="kpi-label">' + esc(label) +
        (badge ? '<span class="approx">' + esc(badge) + '</span>' : '') + '</div>' +
        '<div class="kpi-value">' + esc(value) +
        (unit ? '<span class="unit">' + esc(unit) + '</span>' : '') + '</div>' +
        '<div class="kpi-foot"><span class="kpi-delta">' + esc(footNote) + '</span>' +
        (spark ? Charts.sparkline(spark) : '<span class="kpi-spark"></span>') + '</div></div>';
    }

    function footNote(values, format) {
      var current = values[values.length - 1] || 0;
      var previous = values[values.length - 2] || 0;
      if (!current) {
        // Today (or the newest day) may simply have no data yet: report the
        // 7-day mean instead of a meaningless "-100% vs yesterday".
        var mean = values.reduce(function (sum, value) { return sum + value; }, 0) / values.length;
        return '7 日均 ' + format(mean);
      }
      if (!previous) return '此前无记录';
      var change = ((current - previous) / previous) * 100;
      var sign = change >= 0 ? '▲' : '▼';
      return sign + ' ' + Math.abs(change).toFixed(0) + '% 较前一日';
    }

    function seriesFor(key) {
      if (!daily) return null;
      return daily.map(function (day) { return day.totals[key] || 0; });
    }

    var formats = { duration: Fmt.dur, count: function (value) { return Fmt.num(Math.round(value)); } };

    // Phase 2 (daily present): re-render only the KPI foot and the daily table.
    if (!summary && daily) {
      var kpis2 = $('#kpis');
      if (kpis2 && daily.length) {
        var cards = $$('.kpi-card', kpis2);
        var specs = [
          [seriesFor('recorded_s'), formats.duration],
          [seriesFor('active_s'), formats.duration],
          [seriesFor('apps'), formats.count],
          [seriesFor('events'), formats.count]
        ];
        cards.forEach(function (card, index) {
          var foot = $('.kpi-foot', card);
          if (!foot) return;
          foot.innerHTML = '<span class="kpi-delta">' +
            esc(footNote(specs[index][0], specs[index][1])) + '</span>' +
            Charts.sparkline(specs[index][0]);
        });
      }
      paintDailyTable(daily);
      return;
    }
    if (!summary) return;

    var totals = summary.totals || {};
    var kpis = $('#kpis');
    if (kpis) {
      var rec = seriesFor('recorded_s'), act = seriesFor('active_s');
      var apps = seriesFor('apps'), events = seriesFor('events');
      kpis.innerHTML =
        kpi('记录时长', Fmt.dur(totals.recorded_s || 0), '', rec,
          rec ? footNote(rec, formats.duration) : '近 7 日趋势') +
        kpi('活跃估算', Fmt.dur(totals.active_s || 0), '', act,
          act ? footNote(act, formats.duration) : '近 7 日趋势', '估算') +
        kpi('应用数', Fmt.num(totals.apps || 0), '个', apps,
          apps ? footNote(apps, formats.count) : '近 7 日趋势') +
        kpi('事件数', Fmt.num(totals.events || 0), '条', events,
          events ? footNote(events, formats.count) : '近 7 日趋势');
    }

    var hours = summary.hours || [];
    var hourValues = hours.map(function (row) { return row.duration_s || 0; });
    var peak = hourValues.indexOf(Math.max.apply(null, hourValues.concat([0])));
    var hourHost = $('#hour-chart');
    if (hourHost) {
      Charts.bars(hourHost, {
        labels: hours.map(function (row) { return pad2(row.hour); }),
        values: hourValues,
        xEvery: 3,
        highlight: hourValues[peak] > 0 ? peak : null,
        ariaLabel: '按小时的使用分布，峰值在 ' + pad2(peak) + ' 点，' + Fmt.dur(hourValues[peak] || 0)
      });
    }
    var hourCard = hourHost && hourHost.closest('.card');
    var hint = hourCard && $('.card-head .hint', hourCard);
    if (hint) hint.textContent = (hourValues[peak] > 0
      ? '峰值 ' + pad2(peak) + ':00 · ' + Fmt.dur(hourValues[peak])
      : '该区间没有记录');

    var cats = (summary.categories || []).map(function (row) {
      var kind = (categoriesFor(state.meta).kinds || {})[row.key] || 'neutral';
      return { key: row.key, label: row.key, value: row.duration_s, kind: kind };
    });
    var neutral = 0;
    cats.forEach(function (row) {
      var palette = Charts.colours.kinds;
      row.color = row.kind === 'neutral'
        ? Charts.colours.neutral[Math.min(neutral++, Charts.colours.neutral.length - 1)]
        : (palette[row.kind] || palette.neutral);
    });

    var catHost = $('#cat-chart');
    if (catHost) {
      Charts.stackbar(catHost, {
        segments: cats,
        ariaLabel: '分类构成：' + cats.map(function (row) {
          return row.label + ' ' + Fmt.pct(row.value / (summary.totals.recorded_s || 1));
        }).join('，')
      });
    }

    paintRanked('#view .grid.two .card', 0, summary.top_apps || [], 'app');
    paintRanked('#view .grid.two .card', 1, summary.top_titles || [], 'title');

    if (daily) paintDailyTable(daily);
  }

  function paintDailyTable(daily) {
    var dailyHost = $('#daily-table');
    if (!dailyHost || !daily.length) return;
    var maxDay = Math.max.apply(null, daily.map(function (day) {
      return day.totals.recorded_s || 0;
    }).concat([1]));
    var rows = daily.map(function (day) {
      var date = new Date(day.range.start);
      var label = Fmt.day(day.range.start);
      var share = (day.totals.recorded_s || 0) / maxDay;
      return [
        '<span class="nowrap">' + esc(label) + ' <span class="muted">' + Fmt.weekday(date) + '</span></span>',
        Fmt.dur(day.totals.recorded_s || 0),
        Fmt.dur(day.totals.active_s || 0),
        Fmt.num(day.totals.apps || 0),
        Fmt.num(day.totals.events || 0),
        shareCell(share)
      ];
    });
    dailyHost.innerHTML = tableHTML([
      { label: '日期' }, { label: '记录时长', num: true }, { label: '活跃估算', num: true },
      { label: '应用数', num: true }, { label: '事件数', num: true },
      { label: '占比', num: true, width: '120px' }
    ], rows, { flush: false });
  }

  function paintRanked(selector, index, rows, kind) {
    var cards = $$(selector);
    var card = cards[index];
    if (!card) return;
    var columns = kind === 'app'
      ? [{ label: '应用', width: '38%' }, { label: '时长', num: true, width: '92px' },
        { label: '事件', num: true, width: '72px' }, { label: '占比', num: true, width: '120px' }]
      : [{ label: '标题', width: '46%' }, { label: '时长', num: true, width: '92px' },
        { label: '事件', num: true, width: '72px' }, { label: '占比', num: true, width: '120px' }];
    if (!rows.length) {
      card.innerHTML = card.innerHTML.replace(
        /<div class="table-wrap[\s\S]*$/,
        '<div class="empty"><strong>没有数据</strong><span class="hint">这个时间范围内没有' +
        (kind === 'app' ? '应用' : '窗口标题') + '事件。</span></div>');
      return;
    }
    var body = rows.map(function (row) {
      var meta = kind === 'app' ? kindOfApp(row.key, state.meta) : { kind: 'neutral' };
      return [
        '<span class="cell-key">' + kindDot(meta.kind) +
        '<span class="name" title="' + esc(row.key) + '">' + esc(row.key) + '</span></span>',
        Fmt.dur(row.duration_s),
        Fmt.num(row.events),
        shareCell(row.share)
      ];
    });
    card.innerHTML = card.innerHTML.replace(/<div class="table-wrap[\s\S]*$/, '');
    card.insertAdjacentHTML('beforeend', tableHTML(columns, body, { flush: false }));
  }

  /* ---------------------------------------------------------------- apps */
  function renderApps(window_) {
    renderReportPage({
      window: window_, group: 'app', table: state.tables.apps, route: 'apps',
      title: '应用', sub: '按应用聚合的窗口记录',
      columns: [
        { key: 'key', label: '应用', sort: { asc: 'name_asc' }, width: '30%' },
        { key: 'duration_s', label: '时长', num: true, sort: { asc: 'duration_asc', desc: 'duration_desc' }, width: '104px' },
        { key: 'events', label: '事件', num: true, sort: { desc: 'events_desc' }, width: '84px' },
        { key: 'share', label: '占比', num: true, width: '128px' },
        { key: 'first', label: '首次', width: '104px' },
        { key: 'last', label: '最近', width: '104px' },
        { key: 'category', label: '分类', width: '112px' },
        { key: 'host', label: '主机', width: '112px' }
      ],
      cells: function (row) {
        var meta = kindOfApp(row.key, state.meta);
        return [
          '<span class="cell-key">' + kindDot(meta.kind) +
          '<span class="name" title="' + esc(row.key) + '">' + esc(row.key) + '</span></span>',
          Fmt.dur(row.duration_s),
          Fmt.num(row.events),
          shareCell(row.share),
          '<span class="muted">' + esc(stamp(row.first)) + '</span>',
          '<span class="muted">' + esc(stamp(row.last)) + '</span>',
          meta.category
            ? '<span class="tag k-' + esc(meta.kind) + '">' + esc(meta.label) + '</span>'
            : '<span class="muted">未分类</span>',
          '<span class="muted">' + esc(hostLabel()) + '</span>'
        ];
      }
    });
  }

  /* -------------------------------------------------------------- titles */
  function renderTitles(window_) {
    renderReportPage({
      window: window_, group: 'title', table: state.tables.titles, route: 'titles',
      title: '窗口标题', sub: '按窗口标题聚合的记录',
      columns: [
        { key: 'key', label: '标题', sort: { asc: 'name_asc' }, width: '58%' },
        { key: 'duration_s', label: '时长', num: true, sort: { asc: 'duration_asc', desc: 'duration_desc' }, width: '104px' },
        { key: 'events', label: '事件', num: true, sort: { desc: 'events_desc' }, width: '84px' },
        { key: 'share', label: '占比', num: true, width: '128px' },
        { key: 'last', label: '最近', width: '104px' }
      ],
      cells: function (row) {
        return [
          '<span class="cell-key"><span class="name" title="' + esc(row.key) + '">' +
          esc(row.key) + '</span></span>',
          Fmt.dur(row.duration_s),
          Fmt.num(row.events),
          shareCell(row.share),
          '<span class="muted">' + esc(stamp(row.last)) + '</span>'
        ];
      }
    });
  }

  /* --------------------------------------------------------- report pages */
  function renderReportPage(config) {
    var window_ = config.window;
    var table = config.table;
    var view = $('#view');
    var actions = '<a class="btn" id="csv-link" download href="#">导出 CSV</a>' +
      '<button type="button" class="btn" data-action="reload">刷新</button>';

    view.innerHTML = pageHead(config.title, window_.text, actions) +
      '<div class="card" id="report-card">' +
      '<div class="card-head"><h2>' + esc(config.title) + '明细</h2>' +
      '<span class="hint">' + esc(config.sub) + ' · 回合计 <strong id="total-dur">—</strong> / ' +
      '<strong id="total-events">—</strong> 条事件</span><span class="grow"></span>' +
      '<span class="hint" id="query-time"></span></div>' +
      skeletonHTML(config.columns, 17) +
      '<div class="table-foot"><span id="page-info" class="muted">载入中…</span>' +
      '<span class="grow"></span>' + pagerHTML(table) + '</div></div>';

    function load() {
      var params = Object.assign(rangeParams(window_), {
        group: config.group, scope: 'window', host: state.host, q: state.q,
        sort: table.sort, limit: table.limit, offset: table.offset
      });
      var card = $('#report-card');
      if (card && !$('.sk-row', card)) {
        card.insertAdjacentHTML('afterbegin', '');
      }
      api('/report', params).then(function (payload) {
        var rows = (payload.rows || []).map(function (row, index) {
          return rowCell(row, index, config);
        });
        var columns = config.columns.slice();
        var card = $('#report-card');
        card.innerHTML = '<div class="card-head"><h2>' + esc(config.title) + '明细</h2>' +
          '<span class="hint">' + esc(config.sub) + ' · 回合计 <strong>' +
          esc(Fmt.dur(payload.total.duration_s)) + '</strong> / <strong>' +
          esc(Fmt.num(payload.total.events)) + '</strong> 条事件</span><span class="grow"></span>' +
          '<span class="hint">接口 ' + payload.__ms + ' ms</span></div>' +
          tableHTML(columns, rows, {
            sort: table.sort,
            foot: footRow(config, payload)
          }) +
          '<div class="table-foot"><span class="muted">' + pageInfo(payload, table) + '</span>' +
          '<span class="grow"></span>' + pagerHTML(table) + '</div>';
        wireTable(config);
        $('#csv-link').href = csvURL(config.group, window_);
      }).catch(function (error) {
        var card = $('#report-card');
        card.innerHTML = errorBanner(error, config.route) +
          '<div class="card-body"><div class="empty">表格未载入。</div></div>';
      });
    }
    load();
    wireTable(config);
  }

  function rowCell(row, index, config) {
    return config.cells(row, index);
  }

  function footRow(config, payload) {
    var cells = new Array(config.columns.length).fill('');
    cells[0] = '合计 · 全部筛选结果';
    var durationIndex = config.columns.findIndex(function (col) { return col.key === 'duration_s'; });
    var eventsIndex = config.columns.findIndex(function (col) { return col.key === 'events'; });
    if (durationIndex >= 0) cells[durationIndex] = esc(Fmt.dur(payload.total.duration_s));
    if (eventsIndex >= 0) cells[eventsIndex] = esc(Fmt.num(payload.total.events));
    return cells;
  }

  function pageInfo(payload, table) {
    var from = payload.rows.length ? payload.offset + 1 : 0;
    var to = payload.offset + payload.rows.length;
    var text = '第 ' + from + '–' + to + ' 行';
    if (payload.truncated) text += ' · 还有更多（可翻页或收缩筛选）';
    else text += ' · 已到末尾';
    return esc(text);
  }

  function pagerHTML(table) {
    return '<div class="page-size"><label for="page-size">每页</label>' +
      '<select id="page-size">' +
      [50, 100, 200].map(function (size) {
        return '<option value="' + size + '"' + (size === table.limit ? ' selected' : '') + '>' + size + '</option>';
      }).join('') + '</select></div>' +
      '<div class="pager">' +
      '<button type="button" class="btn" data-page="prev"' + (table.offset === 0 ? ' disabled' : '') + '>上一页</button>' +
      '<button type="button" class="btn" data-page="next">下一页</button></div>';
  }

  function wireTable(config) {
    var table = config.table;
    var card = $('#report-card');
    if (!card) return;
    $$('th.sortable', card).forEach(function (th) {
      function apply() {
        var key = th.dataset.sort;
        var column = config.columns.filter(function (col) { return col.key === key; })[0];
        if (!column || !column.sort) return;
        // Each column names the sort values it supports; a second click flips
        // between the two when the server offers both.
        if (table.sort === column.sort.asc) {
          table.sort = column.sort.desc || column.sort.asc;
        } else if (table.sort === column.sort.desc) {
          table.sort = column.sort.asc || column.sort.desc;
        } else {
          table.sort = column.sort.desc || column.sort.asc;
        }
        table.offset = 0;
        renderCurrent();
      }
      th.addEventListener('click', apply);
      th.addEventListener('keydown', function (event) {
        if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); apply(); }
      });
    });
    $$('[data-page]', card).forEach(function (button) {
      button.addEventListener('click', function () {
        var direction = button.dataset.page;
        if (direction === 'prev') table.offset = Math.max(0, table.offset - table.limit);
        else table.offset += table.limit;
        renderCurrent();
      });
    });
    var size = $('#page-size', card);
    if (size) {
      size.addEventListener('change', function () {
        table.limit = Number(size.value) || 100;
        table.offset = 0;
        savePrefs();
        renderCurrent();
      });
    }
  }

  /* ---------------------------------------------------------------- hours */
  function renderHours(window_) {
    var view = $('#view');
    var end = startOfDay(window_.end).getTime() === startOfDay(new Date()).getTime()
      ? new Date() : window_.end;
    var start = addDays(startOfDay(end), -6);
    var params = {
      start: ns(start), end: ns(end), interval: 'hour', group: 'app', top: 1,
      scope: 'window', tz_offset_min: TZ, host: state.host
    };

    view.innerHTML = pageHead('时段', '近 7 天 · 按本地时间的小时分布',
      '<a class="btn" id="csv-link" download href="#">导出当前区间 CSV</a>' +
      '<button type="button" class="btn" data-action="reload">刷新</button>') +
      '<div class="card"><div class="card-head"><h2>7 × 24 热力图</h2>' +
      '<span class="hint" id="heat-hint">行 = 本地日期，列 = 小时；颜色深浅 = 记录时长</span>' +
      '<span class="grow"></span><span class="hint" id="query-time"></span></div>' +
      '<div class="card-body"><div id="heat"></div>' +
      '<div class="legend-scale" id="heat-legend"></div></div></div>' +
      '<div class="card" style="margin-top:16px"><div class="card-head">' +
      '<h2>各小时合计</h2><span class="hint">近 7 天同一小时的累计时长</span></div>' +
      '<div class="card-body"><div class="chart" id="hours-chart">' +
      '<div class="sk" style="width:100%;height:150px;display:block"></div></div></div></div>';

    $('#csv-link').href = API + '/export.csv?' + query(Object.assign({}, rangeParams(window_), {
      group: 'app', scope: 'window', host: state.host, q: state.q, sort: 'duration_desc'
    }));

    api('/timeseries', params).then(function (payload) {
      var values = (payload.total && payload.total.values) || [];
      var labels = payload.buckets || [];
      var grid = {};
      var dayKeys = [];
      labels.forEach(function (label, index) {
        var date = label.slice(0, 10);
        var hour = Number(label.slice(11, 13));
        if (!grid[date]) { grid[date] = new Array(24).fill(0); dayKeys.push(date); }
        grid[date][hour] = (values[index] || 0);
      });
      if (!dayKeys.length) {
        $('#heat').innerHTML = '<div class="empty"><strong>没有数据</strong>' +
          '<span class="hint">该区间没有窗口记录。</span></div>';
        return;
      }
      var rowValues = dayKeys.map(function (date) { return grid[date]; });
      var maxRow = Math.max.apply(null, rowValues.map(function (row) {
        return Math.max.apply(null, row);
      }).concat([0]));
      Charts.heatmap($('#heat'), {
        rows: dayKeys.map(function (date) {
          return { key: date, label: Fmt.day(date + 'T00:00:00') + ' ' + Fmt.weekday(date + 'T00:00:00') };
        }),
        cols: Array.from({ length: 24 }, function (_, hour) { return pad2(hour); }),
        values: rowValues,
        format: Fmt.dur,
        ariaLabel: '近 7 天按小时的使用热力图，最高一小时 ' + Fmt.dur(maxRow)
      });
      Charts.heatLegend($('#heat-legend'), maxRow);
      var hint = $('#heat-hint');
      if (hint) hint.textContent = '行 = 本地日期，列 = 小时；颜色最深 = ' + Fmt.dur(maxRow);

      var totals = new Array(24).fill(0);
      rowValues.forEach(function (row) {
        row.forEach(function (value, hour) { totals[hour] += value; });
      });
      Charts.bars($('#hours-chart'), {
        labels: totals.map(function (_, hour) { return pad2(hour); }),
        values: totals, xEvery: 3, format: Fmt.dur, formatAxis: Fmt.durCompact,
        ariaLabel: '各小时的累计时长'
      });
      var timeNode = $('#query-time');
      if (timeNode) timeNode.textContent = '接口 ' + payload.__ms + ' ms';
    }).catch(function (error) {
      $('#heat').innerHTML = errorBanner(error, 'hours');
    });
  }

  /* --------------------------------------------------------------- events */
  function renderEvents(window_) {
    var table = state.tables.events;
    var view = $('#view');
    view.innerHTML = pageHead('事件', window_.text,
      '<a class="btn" id="csv-link" download href="#">导出 CSV</a>' +
      '<button type="button" class="btn" data-action="reload">刷新</button>') +
      '<div class="card"><div class="card-head"><h2>原始事件</h2>' +
      '<span class="hint">窗口桶事件，按开始时间倒序</span><span class="grow"></span>' +
      '<label class="muted" for="jump">跳到时间</label>' +
      '<input id="jump" type="datetime-local" step="60" style="height:28px;font:inherit;font-size:12px;' +
      'border:1px solid var(--line);border-radius:6px;padding:0 6px">' +
      '<button type="button" class="btn" id="jump-clear">清除</button></div>' +
      '<div id="events-table">' + skeletonHTML([
        { label: '开始' }, { label: '时长', num: true }, { label: '应用' },
        { label: '标题' }, { label: '桶' }, { label: '原始 JSON' }], 17) + '</div>' +
      '<div class="table-foot"><span class="muted" id="page-info">载入中…</span>' +
      '<span class="grow"></span>' + pagerHTML(table) + '</div></div>';

    var csv = API + '/export.csv?' + query(Object.assign({}, rangeParams(window_), {
      group: 'app', scope: 'window', host: state.host, q: state.q, sort: 'duration_desc'
    }));
    $('#csv-link').href = csv;

    function load() {
      var params = Object.assign(rangeParams(window_), {
        scope: 'window', q: state.q, sort: table.sort,
        limit: table.limit, offset: table.offset
      });
      api('/events', params).then(function (payload) {
        var rows = (payload.items || []).map(function (item) {
          var raw = JSON.stringify(item.data && Object.keys(item.data).length ? item.data : {}, null, 2);
          return '<tr>' +
            '<td class="nowrap muted">' + esc(Fmt.day(item.start) + ' ' + Fmt.clock(item.start)) + '</td>' +
            '<td class="num">' + esc(Fmt.dur(item.duration_s)) + '</td>' +
            '<td><span class="cell-key">' + kindDot(kindOfApp(item.app, state.meta).kind) +
            '<span class="name">' + esc(item.app || '—') + '</span></span></td>' +
            '<td class="cut"><span class="name" title="' + esc(item.title || '') + '">' +
            esc(item.title || '—') + '</span></td>' +
            '<td class="mono muted">' + esc(item.bucket) + '</td>' +
            '<td><details class="raw"><summary>展开</summary><pre>' +
            esc(item.data_omitted ? '（data 超过 2 KB，已省略）' : raw) + '</pre></details></td>' +
            '</tr>';
        }).join('');
        var columns = [
          { label: '开始', width: '150px' }, { label: '时长', num: true, width: '72px' },
          { label: '应用', width: '184px' }, { label: '标题' }, { label: '桶', width: '248px' },
          { label: '原始 JSON', width: '96px' }
        ];
        var head = columns.map(function (col) {
          return '<th scope="col"' + (col.num ? ' class="num"' : '') +
            (col.width ? ' style="width:' + col.width + '"' : '') + '>' + esc(col.label) + '</th>';
        }).join('');
        $('#events-table').innerHTML = '<div class="table-wrap"><table><thead><tr>' + head +
          '</tr></thead><tbody>' + (rows ||
            '<tr><td colspan="6"><div class="empty"><strong>没有事件</strong>' +
            '<span class="hint">这个时间范围内没有窗口事件，试试放宽时间范围或清空搜索。</span>' +
            '</div></td></tr>') + '</tbody></table></div>';
        $('#page-info').textContent = pageInfo({
          rows: payload.items, offset: payload.offset, truncated: payload.truncated
        }, table);
        var next = $('[data-page="next"]');
        var prev = $('[data-page="prev"]');
        if (next) next.disabled = !payload.truncated;
        if (prev) prev.disabled = payload.offset === 0;
      }).catch(function (error) {
        $('#events-table').innerHTML = errorBanner(error, 'events');
      });
    }

    function renderCurrent() { load(); }

    $$('[data-page]', view).forEach(function (button) {
      button.addEventListener('click', function () {
        if (button.dataset.page === 'prev') {
          table.offset = Math.max(0, table.offset - table.limit);
        } else {
          table.offset += table.limit;
        }
        load();
      });
    });
    var size = $('#page-size', view);
    if (size) {
      size.addEventListener('change', function () {
        table.limit = Number(size.value) || 50;
        table.offset = 0;
        load();
      });
    }
    var jump = $('#jump');
    if (jump) {
      jump.addEventListener('change', function () {
        if (!jump.value) return;
        var start = new Date(jump.value);
        if (isNaN(start)) return;
        table.offset = 0;
        api('/events', Object.assign(rangeParams({ start: start, end: window_.end }), {
          scope: 'window', q: state.q, sort: 'start_asc',
          limit: table.limit, offset: 0
        })).then(function (payload) {
          var first = (payload.items || [])[0];
          toast(first ? '从 ' + Fmt.datetime(first.start) + ' 起，共 ' + payload.items.length + ' 条预览'
            : '该时间之后没有事件');
          table.offset = 0;
          load();
        }).catch(function (error) { toast('跳转失败：' + error.message); });
      });
    }
    var clear = $('#jump-clear');
    if (clear) clear.addEventListener('click', function () { if (jump) jump.value = ''; });

    load();
  }

  /* ------------------------------------------------------------- settings */
  function renderSettings(window_) {
    var view = $('#view');
    view.innerHTML = pageHead('设置', '桶、分类映射与导出',
      '<button type="button" class="btn" data-action="reload">刷新</button>') +
      '<div class="card"><div class="card-head"><h2>桶</h2>' +
      '<span class="hint">每台设备/每个 epoch 一个桶；按最近事件倒序</span></div>' +
      skeletonHTML([{ label: '桶 ID' }, { label: '类型', width: '180px' },
        { label: '主机', width: '140px' }, { label: '事件', num: true, width: '100px' },
        { label: '最近', width: '160px' }], 8) + '</div>' +
      '<div class="grid two" style="margin-top:16px">' +
      '<div class="card"><div class="card-head"><h2>分类映射</h2>' +
      '<span class="hint">只读</span></div><div class="card-body" id="mapping">' +
      '<span class="sk" style="width:70%;height:9px;display:block"></span></div></div>' +
      '<div class="card"><div class="card-head"><h2>导出与概况</h2></div>' +
      '<div class="card-body" id="export-panel">' +
      '<span class="sk" style="width:60%;height:9px;display:block"></span></div></div></div>';

    api('/meta').then(function (meta) {
      var buckets = meta.buckets || [];
      var rows = buckets.map(function (bucket) {
        return [
          '<span class="mono">' + esc(bucket.id) + '</span>',
          esc(bucket.type || '—'),
          esc(bucket.hostname || '—'),
          Fmt.num(bucket.events),
          '<span class="muted">' + esc(Fmt.datetime(new Date(bucket.last_ns / 1e6).toISOString())) + '</span>'
        ];
      });
      var first = $('#view .card');
      first.innerHTML = '<div class="card-head"><h2>桶</h2>' +
        '<span class="hint">共 ' + buckets.length + ' 个桶 · 按最近事件倒序</span></div>' +
        tableHTML([
          { label: '桶 ID' }, { label: '类型', width: '180px' }, { label: '主机', width: '140px' },
          { label: '事件', num: true, width: '100px' }, { label: '最近', width: '160px' }
        ], rows, { flush: false });

      var categories = categoriesFor(meta);
      var apps = Object.keys(categories.apps).sort();
      var grouped = {};
      apps.forEach(function (app) {
        var name = categories.apps[app];
        (grouped[name] = grouped[name] || []).push(app);
      });
      var mapping = Object.keys(grouped).sort().map(function (name) {
        var kind = categories.kinds[name] || 'neutral';
        return '<div style="margin-bottom:10px">' +
          '<div style="display:flex;align-items:center;gap:6px;margin-bottom:4px">' +
          '<span class="tag k-' + esc(kind) + '">' + esc(name) + '</span>' +
          '<span class="muted">' + grouped[name].length + ' 个应用</span></div>' +
          '<div class="muted" style="font-size:12px;line-height:1.7">' +
          grouped[name].map(function (app) { return esc(app); }).join(' · ') + '</div></div>';
      }).join('') || '<div class="empty">没有分类映射。</div>';
      $('#mapping').innerHTML = mapping;

      var groups = [
        { key: 'app', label: '应用' }, { key: 'title', label: '窗口标题' },
        { key: 'category', label: '分类' }, { key: 'host', label: '主机' }
      ];
      $('#export-panel').innerHTML =
        '<dl class="kv">' +
        '<dt>版本</dt><dd class="mono">' + esc(meta.version || '—') + '</dd>' +
        '<dt>主机</dt><dd>' + esc((meta.hosts || []).join('、') || '—') + '</dd>' +
        '<dt>数据范围</dt><dd>' + esc(Fmt.datetime(new Date(meta.range.first_ns / 1e6).toISOString())) +
        ' → ' + esc(Fmt.datetime(new Date(meta.range.last_ns / 1e6).toISOString())) + '</dd>' +
        '<dt>当前区间</dt><dd>' + esc(window_.text) + '</dd>' +
        '<dt>时区偏移</dt><dd>UTC' + (TZ >= 0 ? '+' : '') + (TZ / 60) + '</dd>' +
        '</dl>' +
        '<div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap">' +
        groups.map(function (group) {
          var href = API + '/export.csv?' + query(Object.assign({}, rangeParams(window_), {
            group: group.key, scope: 'window', host: state.host, q: state.q, sort: 'duration_desc'
          }));
          return '<a class="btn" download href="' + esc(href) + '">导出' + group.label + '</a>';
        }).join('') + '</div>';
    }).catch(function (error) {
      $('#view .card').innerHTML = errorBanner(error, 'settings');
    });
  }

  /* --------------------------------------------------------------- router */
  var ROUTES = {
    overview: { label: '概览', render: renderOverview, search: false },
    apps: { label: '应用', render: renderApps, search: true },
    titles: { label: '窗口标题', render: renderTitles, search: true },
    hours: { label: '时段', render: renderHours, search: false },
    events: { label: '事件', render: renderEvents, search: true },
    settings: { label: '设置', render: renderSettings, search: false }
  };

  function currentRoute() {
    var hash = (location.hash || '').replace(/^#\/?/, '').split('?')[0];
    return ROUTES[hash] ? hash : 'overview';
  }

  function renderCurrent() {
    var route = currentRoute();
    state.route = route;
    var config = ROUTES[route];
    $$('.nav a').forEach(function (link) {
      if (link.dataset.route === route) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    });
    var search = $('.search-field');
    if (search) search.hidden = !config.search;
    var window_ = currentWindow();
    state.window = window_;
    var label = $('#range-label');
    if (label) label.textContent = window_.label + ' · ' + window_.text;
    Charts.hideTip();
    document.title = config.label + ' · ActivityWatch Cloud';
    try {
      config.render(window_);
    } catch (error) {
      $('#view').innerHTML = errorBanner({ status: 0, message: error.message }, route);
    }
  }

  function boot() {
    $$('.chip[data-range]').forEach(function (chip) {
      chip.addEventListener('click', function () {
        var range = chip.dataset.range;
        if (range === 'custom') {
          openCustom();
          return;
        }
        state.range = range;
        state.custom = null;
        setPressed(range);
        savePrefs();
        renderCurrent();
      });
    });
    setPressed(state.range);

    var host = $('#host');
    if (host) {
      host.addEventListener('change', function () {
        state.host = host.value;
        state.daily = {};
        state.dailySeries = null;
        savePrefs();
        renderCurrent();
      });
    }

    var search = $('#q');
    if (search) {
      search.addEventListener('input', debounce(function () {
        state.q = search.value.trim();
        var table = state.tables[state.route];
        if (table) table.offset = 0;
        if (state.route === 'apps' || state.route === 'titles') {
          renderCurrent();
        } else if (state.route === 'events') {
          state.tables.events.offset = 0;
          renderCurrent();
        }
      }, 260));
    }

    document.addEventListener('click', function (event) {
      var target = event.target.closest('[data-action="reload"]');
      if (target) { renderCurrent(); return; }
      var retry = event.target.closest('[data-retry]');
      if (retry) { renderCurrent(); return; }
      if (!event.target.closest('#custom-range') && !event.target.closest('[data-range="custom"]')) {
        var popover = $('#custom-range');
        if (popover && !popover.hidden && !event.target.closest('#cr-apply')) closeCustom();
      }
    });

    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape') closeCustom();
      if (event.key === '/' && document.activeElement !== $('#q')) {
        var box = $('#q');
        if (box && !box.closest('.search-field').hidden) { event.preventDefault(); box.focus(); }
      }
    });

    var apply = $('#cr-apply');
    if (apply) {
      apply.addEventListener('click', function () {
        var start = new Date($('#cr-start').value);
        var end = new Date($('#cr-end').value);
        if (isNaN(start) || isNaN(end) || start >= end) {
          toast('开始时间需要早于结束时间');
          return;
        }
        state.range = 'custom';
        state.custom = { start: start, end: end };
        state.daily = {};
        state.dailySeries = null;
        setPressed('custom');
        closeCustom();
        renderCurrent();
      });
    }
    var cancel = $('#cr-cancel');
    if (cancel) cancel.addEventListener('click', closeCustom);

    window.addEventListener('hashchange', renderCurrent);
    loadMeta().catch(function () { /* the pages show their own errors */ })
      .then(renderCurrent);
  }

  function setPressed(range) {
    $$('.chip[data-range]').forEach(function (chip) {
      chip.setAttribute('aria-pressed', chip.dataset.range === range ? 'true' : 'false');
    });
  }

  function openCustom() {
    var popover = $('#custom-range');
    var window_ = currentWindow();
    function value(date) {
      return date.getFullYear() + '-' + pad2(date.getMonth() + 1) + '-' + pad2(date.getDate()) +
        'T' + pad2(date.getHours()) + ':' + pad2(date.getMinutes());
    }
    $('#cr-start').value = value(window_.start);
    $('#cr-end').value = value(window_.end);
    popover.hidden = false;
    $('#cr-start').focus();
  }
  function closeCustom() {
    var popover = $('#custom-range');
    if (popover) popover.hidden = true;
  }

  function csvURL(group, window_) {
    return API + '/export.csv?' + query(Object.assign({}, rangeParams(window_), {
      group: group, scope: 'window', host: state.host, q: state.q,
      sort: state.tables.apps.sort
    }));
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
