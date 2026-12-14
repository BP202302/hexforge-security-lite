/* HexForge Lite terminal theme: code rain, boot log, reveal. No dependencies. */
(function () {
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function rain() {
    if (reduce) return;
    var c = document.createElement('canvas');
    c.id = 'rain';
    c.setAttribute('aria-hidden', 'true');
    document.body.prepend(c);
    var x = c.getContext('2d'), cols, drops, fs = 15;
    var chars = '01<>/{}[]#$%&*=+;:hexforge0x7f'.split('');
    function size() {
      c.width = window.innerWidth;
      c.height = window.innerHeight;
      cols = Math.ceil(c.width / fs);
      drops = Array.from({ length: cols }, function () { return Math.random() * -60; });
    }
    size();
    window.addEventListener('resize', size);
    setInterval(function () {
      x.fillStyle = 'rgba(2,5,3,0.12)';
      x.fillRect(0, 0, c.width, c.height);
      x.font = fs + 'px monospace';
      for (var i = 0; i < cols; i++) {
        x.fillStyle = Math.random() > 0.96 ? '#d8ffe6' : '#39ff88';
        x.fillText(chars[(Math.random() * chars.length) | 0], i * fs, drops[i] * fs);
        if (drops[i] * fs > c.height && Math.random() > 0.975) drops[i] = 0;
        drops[i] += 1;
      }
    }, 60);
  }

  function boot() {
    document.querySelectorAll('pre[data-boot]').forEach(function (pre) {
      var lines = pre.querySelectorAll('.ln');
      if (reduce) { lines.forEach(function (l) { l.classList.add('on'); }); return; }
      var i = 0;
      (function next() {
        if (i >= lines.length) return;
        lines[i++].classList.add('on');
        setTimeout(next, i === 1 ? 500 : 260 + Math.random() * 260);
      })();
    });
  }

  function reveal() {
    var els = document.querySelectorAll('.section, .proof-strip, .cta-panel');
    if (reduce || !('IntersectionObserver' in window)) return;
    els.forEach(function (el) {
      var r = el.getBoundingClientRect();
      if (r.top > window.innerHeight) el.classList.add('hf-hide');
    });
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) { e.target.classList.remove('hf-hide'); io.unobserve(e.target); }
      });
    }, { threshold: 0.08 });
    els.forEach(function (el) { io.observe(el); });
    window.addEventListener('scroll', function () {
      document.querySelectorAll('.hf-hide').forEach(function (el) {
        if (el.getBoundingClientRect().top < window.innerHeight) el.classList.remove('hf-hide');
      });
    }, { passive: true });
  }

  function start() { rain(); boot(); reveal(); }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
