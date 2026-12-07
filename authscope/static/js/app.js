(() => {
  'use strict';
  const clock = document.querySelector('#local-clock');
  if (clock) { const fmt = () => { clock.textContent = new Date().toLocaleTimeString([], {hour:'2-digit', minute:'2-digit'}); }; fmt(); setInterval(fmt, 30000); }
  const menu = document.querySelector('#menu-toggle');
  if (menu) menu.addEventListener('click', () => document.querySelector('#sidebar')?.classList.toggle('open'));

  // Pointer-driven CSS 3D cube; no external script, fonts, GPU library, or cloud.
  const stage = document.querySelector('#cube-stage');
  const cube = document.querySelector('#cube');
  if (stage && cube) {
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    let x = -24, y = 34, dragging = false, px = 0, py = 0, last = performance.now();
    const render = now => {
      const dt = Math.min((now-last)/16.67, 3); last = now;
      if (!dragging && !reduced) y += 0.12 * dt;
      cube.style.transform = `rotateX(${x}deg) rotateY(${y}deg)`;
      requestAnimationFrame(render);
    };
    stage.addEventListener('pointerdown', e => { dragging = true; px=e.clientX; py=e.clientY; stage.setPointerCapture(e.pointerId); });
    stage.addEventListener('pointermove', e => { if (!dragging) return; y += (e.clientX-px)*.55; x -= (e.clientY-py)*.55; px=e.clientX; py=e.clientY; });
    const release = () => { dragging = false; };
    stage.addEventListener('pointerup', release); stage.addEventListener('pointercancel', release);
    requestAnimationFrame(render);
  }

  // Preview uses ordinary fetch, while checklist and job polling can use HTMX.
  // If HTMX isn't installed, below fallback makes the essential screens functional.
  const form = document.querySelector('#scan-form');
  if (form) {
    const previewUrl = JSON.parse(document.querySelector('#preview-meta').textContent).url;
    const container = document.querySelector('#command-preview');
    const load = async () => {
      try {
        const data = new FormData(form);
        const response = await fetch(previewUrl, {method:'POST',body:data,credentials:'same-origin'});
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        container.innerHTML = await response.text();
      } catch { container.textContent = 'Unable to load preview'; }
    };
    document.querySelector('#refresh-preview')?.addEventListener('click', load);
    form.addEventListener('change', load);
    let debounce;
    form.addEventListener('input', () => { clearTimeout(debounce); debounce=setTimeout(load, 320); });
    load();
  }
  if (!window.htmx) {
    document.querySelectorAll('.check-controls[hx-post]').forEach(form => {
      form.addEventListener('submit', async e => {
        e.preventDefault();
        try {
          const response=await fetch(form.getAttribute('hx-post'), {method:'POST', body:new FormData(form)});
          if (!response.ok) throw new Error();
          const host=document.querySelector(form.getAttribute('hx-target'));
          if (host) host.outerHTML=await response.text();
        } catch { form.submit(); }
      });
    });
    const panel=document.querySelector('#job-status[hx-get]');
    if (panel) {
      async function refresh() {
        try { const response=await fetch(panel.getAttribute('hx-get')); if (response.ok) panel.innerHTML=await response.text(); } catch {}
      }
      refresh(); setInterval(refresh, 2000);
    }
  }
})();
