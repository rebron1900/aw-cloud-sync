/* ActivityWatch Cloud r5.0 — webui-v1 charts.
   Hand-rolled SVG + CSS grid: no library, no network, no build step.
   Exposes `window.Charts` and the shared number/date formatters `window.Fmt`. */
(function (global) {
  'use strict';

  var DAY_NAMES = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'];

  /* ------------------------------------------------------------- format */
  var Fmt = {
    /** 3903.4 -> "1h 05m"; 52.2 -> "52m"; 7 -> "7s" */
    dur: function (seconds) {
      var s = Math.max(0, Math.round(seconds || 0));
      if (s < 60) return s + 's';
      var m = Math.floor(s / 60), h = Math.floor(m / 60);
      if (h < 1) return m + 'm';
      if (h < 10) return h + 'h ' + String(m % 60).padStart(2, '0') + 'm';
      return h + 'h ' + String(m % 60).padStart(2, '0') + 'm';
    },
    /** compact for axes: 3600 -> "1h", 5400 -> "1.5h", 300 -> "5m" */
    durCompact: function (seconds) {
      var s = Math.max(0, seconds || 0);
      if (s < 60) return Math.round(s) + 's';
      if (s < 3600) return Math.round(s / 60) + 'm';
      var h = s / 3600;
      return (h >= 10 ? Math.round(h) : Math.round(h * 10) / 10) + 'h';
    },
    /** 1234567 -> "1,234,567" */
    num: function (value) {
      return Number(value || 0).toLocaleString('en-US');
    },
    pct: function (value) {
      var p = (value || 0) * 100;
      if (p > 0 && p < 0.1) return '<0.1%';
      return (p >= 10 ? p.toFixed(0) : p.toFixed(1)) + '%';
    },
    time: function (iso) {
      if (!iso) return '—';
      var d = new Date(iso);
      if (isNaN(d)) return '—';
      return d.toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit', hour12: false });
    },
    clock: function (iso) {
      if (!iso) return '—';
      var d = new Date(iso);
      if (isNaN(d)) return '—';
      return d.toLocaleTimeString('zh-CN', {
        hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false
      });
    },
    datetime: function (iso) {
      if (!iso) return '—';
      var d = new Date(iso);
      if (isNaN(d)) return '—';
      return d.toLocaleString('zh-CN', {
        year: 'numeric', month: '2-digit', day: '2-digit',
        hour: '2-digit', minute: '2-digit', hour12: false
      }).replace(/\//g, '-');
    },
    day: function (iso) {
      if (!iso) return '—';
      var d = new Date(iso);
      if (isNaN(d)) return '—';
      var mm = String(d.getMonth() + 1).padStart(2, '0');
      var dd = String(d.getDate()).padStart(2, '0');
      return (d.getMonth() + 1) + '-' + dd;
    },
    weekday: function (iso) {
      var d = new Date(iso);
      return isNaN(d) ? '' : DAY_NAMES[d.getDay()];
    }
  };

  /* ------------------------------------------------------------ tooltip */
  var tip = null;
  function tipEl() {
    if (!tip) tip = document.getElementById('chart-tip');
    return tip;
  }
  function showTip(event, text) {
    var node = tipEl();
    if (!node) return;
    node.textContent = text;
    node.hidden = false;
    node.style.left = event.clientX + 'px';
    node.style.top = event.clientY + 'px';
  }
  function hideTip() {
    var node = tipEl();
    if (node) node.hidden = true;
  }

  var NS = 'http://www.w3.org/2000/svg';
  function svgEl(name, attrs) {
    var node = document.createElementNS(NS, name);
    for (var key in attrs) {
      if (Object.prototype.hasOwnProperty.call(attrs, key)) node.setAttribute(key, attrs[key]);
    }
    return node;
  }

  function niceMax(value) {
    if (!value || value <= 0) return 60;
    var exp = Math.pow(10, Math.floor(Math.log10(value)));
    var steps = [1, 1.5, 2, 2.5, 3, 4, 5, 7.5, 10];
    for (var i = 0; i < steps.length; i++) {
      if (value <= steps[i] * exp) return steps[i] * exp;
    }
    return 10 * exp;
  }

  /* --------------------------------------------------------------- bars */
  /**
   * Vertical bars with a hairline grid and an optional highlighted bar.
   * opts: {labels, values, ariaLabel, xEvery, highlight, format, height}
   */
  function bars(host, opts) {
    if (!host) return;
    var values = opts.values || [];
    var labels = opts.labels || [];
    var format = opts.format || Fmt.dur;
    var tick = opts.formatAxis || Fmt.durCompact;
    var height = opts.height || 168;
    var padTop = 10, padBottom = 20, padLeft = 40, padRight = 4;

    function draw() {
      host.textContent = '';
      var width = Math.max(280, host.clientWidth || 640);
      var innerW = width - padLeft - padRight;
      var innerH = height - padTop - padBottom;
      var max = niceMax(Math.max.apply(null, values.concat([0])));
      var step = values.length ? innerW / values.length : innerW;
      var barW = Math.max(3, Math.min(26, step - 2));

      var svg = svgEl('svg', {
        viewBox: '0 0 ' + width + ' ' + height,
        width: width, height: height, role: 'img',
        'aria-label': opts.ariaLabel || '柱状图'
      });

      [0, 0.5, 1].forEach(function (fraction) {
        var y = padTop + innerH * (1 - fraction);
        svg.appendChild(svgEl('line', {
          x1: padLeft, x2: width - padRight, y1: y, y2: y,
          stroke: fraction === 0 ? '#e6e8ec' : '#f1f3f6', 'stroke-width': 1
        }));
        var text = svgEl('text', {
          x: padLeft - 6, y: y + 3.5, 'text-anchor': 'end',
          fill: '#9aa1ad', 'font-size': 10.5
        });
        text.textContent = tick(max * fraction);
        svg.appendChild(text);
      });

      values.forEach(function (value, index) {
        var h = max ? Math.max(value > 0 ? 1.5 : 0, (value / max) * innerH) : 0;
        var x = padLeft + index * step + (step - barW) / 2;
        var y = padTop + innerH - h;
        var isDim = opts.highlight != null && index !== opts.highlight;
        var rect = svgEl('rect', {
          x: x, y: y, width: barW, height: Math.max(h, 0.6), rx: Math.min(2, barW / 2),
          fill: isDim ? '#c9d2f7' : '#3b5bdb'
        });
        rect.style.transition = 'fill .12s';
        svg.appendChild(rect);

        var hit = svgEl('rect', {
          x: padLeft + index * step, y: padTop, width: step, height: innerH,
          fill: 'transparent'
        });
        hit.addEventListener('mousemove', function (event) {
          showTip(event, (labels[index] || index) + ' · ' + format(value));
        });
        hit.addEventListener('mouseleave', hideTip);
        svg.appendChild(hit);

        var every = opts.xEvery || 1;
        if (index % every === 0) {
          var label = svgEl('text', {
            x: padLeft + index * step + step / 2, y: height - 6,
            'text-anchor': 'middle', fill: '#9aa1ad', 'font-size': 10.5
          });
          label.textContent = labels[index];
          svg.appendChild(label);
        }
      });

      host.appendChild(svg);
    }

    draw();
    if (global.ResizeObserver) {
      var pending = 0;
      var observer = new ResizeObserver(function () {
        cancelAnimationFrame(pending);
        pending = requestAnimationFrame(draw);
      });
      observer.observe(host);
    }
  }

  /* ----------------------------------------------------------- sparkline */
  function sparkline(values, opts) {
    opts = opts || {};
    var width = opts.width || 92, height = opts.height || 26, pad = 2;
    var data = (values || []).map(Number);
    var max = Math.max.apply(null, data.concat([0]));
    var min = Math.min.apply(null, data.concat([0]));
    var span = max - min || 1;
    var count = data.length;
    if (count === 0) return '';
    var points = data.map(function (value, index) {
      var x = pad + (count === 1 ? (width - pad * 2) / 2 : (index / (count - 1)) * (width - pad * 2));
      var y = pad + (1 - (value - min) / span) * (height - pad * 2);
      return [x, y];
    });
    var line = points.map(function (point, index) {
      return (index ? 'L' : 'M') + point[0].toFixed(1) + ' ' + point[1].toFixed(1);
    }).join(' ');
    var area = line + ' L' + points[points.length - 1][0].toFixed(1) + ' ' + (height - pad) +
      ' L' + points[0][0].toFixed(1) + ' ' + (height - pad) + ' Z';
    return '<svg class="kpi-spark" viewBox="0 0 ' + width + ' ' + height + '" width="' + width +
      '" height="' + height + '" aria-hidden="true">' +
      '<path d="' + area + '" fill="' + (opts.color || '#3b5bdb') + '" opacity="0.10"></path>' +
      '<path d="' + line + '" fill="none" stroke="' + (opts.color || '#3b5bdb') +
      '" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"></path>' +
      '<circle cx="' + points[points.length - 1][0].toFixed(1) + '" cy="' +
      points[points.length - 1][1].toFixed(1) + '" r="2.1" fill="' + (opts.color || '#3b5bdb') +
      '"></circle></svg>';
  }

  /* --------------------------------------------------------- stacked bar */
  /**
   * segments: [{key, label, value, color}] — rendered as one horizontal bar
   * plus a legend with percentages.
   */
  function stackbar(host, opts) {
    if (!host) return;
    var segments = (opts.segments || []).filter(function (s) { return s.value > 0; });
    var total = segments.reduce(function (sum, s) { return sum + s.value; }, 0);
    if (!segments.length || !total) {
      host.innerHTML = '<div class="empty"><span>该区间没有可分类的时长</span></div>';
      return;
    }
    var bar = '<div class="stackbar" role="img" aria-label="' + (opts.ariaLabel || '分类占比') + '">' +
      segments.map(function (s) {
        var pct = (s.value / total) * 100;
        return '<span style="width:' + pct.toFixed(2) + '%;background:' + s.color +
          '" title="' + s.label + ' · ' + Fmt.dur(s.value) + '（' + Fmt.pct(s.value / total) + '）"></span>';
      }).join('') + '</div>';
    var legend = '<div class="legend">' + segments.map(function (s) {
      return '<span class="legend-item"><span class="swatch" style="background:' + s.color +
        '"></span>' + s.label + '<span class="pct">' + Fmt.pct(s.value / total) + '</span></span>';
    }).join('') + '</div>';
    host.innerHTML = bar + legend;
  }

  /* ------------------------------------------------------------- heatmap */
  /**
   * rows: [{key, label}], cols: labels array, values: [[number per col] per row]
   */
  function heatmap(host, opts) {
    if (!host) return;
    var rows = opts.rows || [];
    var cols = opts.cols || [];
    var values = opts.values || [];
    var format = opts.format || Fmt.dur;
    var max = 0;
    values.forEach(function (row) {
      row.forEach(function (value) { if (value > max) max = value; });
    });
    function colour(value) {
      if (!max || value <= 0) return null;
      // A floor keeps the low end visible against the empty-cell grey.
      var t = 0.16 + 0.84 * Math.min(1, Math.sqrt(value / max));
      var from = [226, 232, 251], to = [59, 91, 219];
      var rgb = from.map(function (channel, index) {
        return Math.round(channel + (to[index] - channel) * t);
      });
      return 'rgb(' + rgb.join(',') + ')';
    }
    var html = '<div class="heat" style="grid-template-columns:56px repeat(' + cols.length +
      ',minmax(0,1fr))">';
    html += '<span></span>';
    cols.forEach(function (label, index) {
      html += '<span class="heat-col-label">' + (index % 3 === 0 ? label : '') + '</span>';
    });
    rows.forEach(function (row, rowIndex) {
      html += '<span class="heat-row-label">' + row.label + '</span>';
      cols.forEach(function (colLabel, colIndex) {
        var value = (values[rowIndex] || [])[colIndex] || 0;
        var fill = colour(value);
        html += '<span class="cell" data-empty="' + (value > 0 ? '0' : '1') + '"' +
          (fill ? ' style="background:' + fill + '"' : '') +
          ' data-day="' + row.key + '" data-hour="' + colIndex + '"' +
          ' data-value="' + value + '"' +
          ' aria-label="' + row.key + ' ' + String(colIndex).padStart(2, '0') + ':00 ' +
          format(value) + '"></span>';
      });
    });
    html += '</div>';
    host.innerHTML = html;

    Array.prototype.forEach.call(host.querySelectorAll('.cell'), function (cell) {
      cell.addEventListener('mousemove', function (event) {
        var value = Number(cell.dataset.value || 0);
        showTip(event, cell.dataset.day + ' ' + String(cell.dataset.hour).padStart(2, '0') +
          ':00 · ' + (value > 0 ? format(value) : '无记录'));
      });
      cell.addEventListener('mouseleave', hideTip);
    });
  }

  /** Colour scale legend for the heatmap. */
  function heatLegend(host, max) {
    if (!host) return;
    var stops = [0.15, 0.35, 0.55, 0.75, 1];
    host.innerHTML = '<span>0</span><span class="scale">' + stops.map(function (t) {
      var from = [238, 241, 253], to = [59, 91, 219];
      var rgb = from.map(function (channel, index) {
        return Math.round(channel + (to[index] - channel) * t);
      });
      return '<span style="background:rgb(' + rgb.join(',') + ')"></span>';
    }).join('') + '</span><span>' + Fmt.dur(max) + '</span>';
  }

  global.Fmt = Fmt;
  global.Charts = { bars: bars, sparkline: sparkline, stackbar: stackbar,
                    heatmap: heatmap, heatLegend: heatLegend, hideTip: hideTip,
                    colours: {
                      kinds: { productive: '#12805c', distracting: '#c02a2a', neutral: '#6b7280' },
                      neutral: ['#6b7280', '#8b93a1', '#aab1bc', '#c8cdd6', '#dde1e7'],
                      accent: '#3b5bdb', grey: '#9aa1ad'
                    } };
})(window);
