(function () {
  'use strict';
  var $ = function (s, r) { return (r || document).querySelector(s); };
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }

  // ---------- live demo iframe ----------
  // Load the iframe once it is near the viewport so the first paint stays fast.
  var frame = $('#demo-frame');
  function load() { if (!frame.src) frame.src = frame.dataset.src; }
  if ('IntersectionObserver' in window) {
    new IntersectionObserver(function (es, o) { if (es[0].isIntersecting) { load(); o.disconnect(); } }, { rootMargin: '600px' }).observe($('#demo'));
  } else { load(); }

  // ---------- install commands ----------
  var cmds = ['git clone https://github.com/Netdoodle/HomeXDR.git && cd HomeXDR/deploy', 'cp .env.example .env', 'docker compose up -d'];
  var cbox = $('#cmds');
  cmds.forEach(function (t) {
    var row = el('div', 'cmd'), code = el('code', '', t), b = el('button', '', 'Copy');
    b.addEventListener('click', function () {
      var done = function () { b.textContent = 'Copied'; setTimeout(function () { b.textContent = 'Copy'; }, 1500); };
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(t).then(done, function () { sel(code); });
      else sel(code);
    });
    function sel(node) { var r = document.createRange(); r.selectNodeContents(node); var s = getSelection(); s.removeAllRanges(); s.addRange(r); }
    row.appendChild(code); row.appendChild(b); cbox.appendChild(row);
  });
})();
