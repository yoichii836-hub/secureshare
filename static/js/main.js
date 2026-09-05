/* SecureShare v3 — Main JS */
'use strict';

document.addEventListener('DOMContentLoaded', () => {

  /* ── Upload Modal ─────────────────────────────── */
  window.openUploadModal = () => {
    document.getElementById('uploadBackdrop')?.classList.add('open');
  };
  window.closeUploadModal = (e) => {
    if (e.target.id === 'uploadBackdrop') closeUploadModalDirect();
  };
  window.closeUploadModalDirect = () => {
    document.getElementById('uploadBackdrop')?.classList.remove('open');
  };
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') closeUploadModalDirect();
  });

  /* ── Drag & Drop ──────────────────────────────── */
  const dropZone  = document.getElementById('dropZone');
  const fileInp   = document.getElementById('fileInput');
  const fileChosen= document.getElementById('fileChosen');

  if (dropZone && fileInp) {
    ['dragenter','dragover'].forEach(ev =>
      dropZone.addEventListener(ev, e => { e.preventDefault(); dropZone.classList.add('drag-over'); })
    );
    ['dragleave','dragend','drop'].forEach(ev =>
      dropZone.addEventListener(ev, e => { e.preventDefault(); dropZone.classList.remove('drag-over'); })
    );
    dropZone.addEventListener('drop', e => {
      e.preventDefault();
      if (e.dataTransfer.files[0]) { fileInp.files = e.dataTransfer.files; showFile(e.dataTransfer.files[0]); }
    });
    fileInp.addEventListener('change', () => { if (fileInp.files[0]) showFile(fileInp.files[0]); });
  }

  function showFile(f) {
    if (fileChosen) {
      fileChosen.classList.remove('hidden');
      fileChosen.textContent = `📎  ${f.name}   (${fmtSize(f.size)})`;
    }
  }
  function fmtSize(b) {
    if (b < 1024) return b + ' B';
    if (b < 1048576) return (b/1024).toFixed(1) + ' KB';
    return (b/1048576).toFixed(1) + ' MB';
  }

  /* ── Password visibility toggle ─────────────── */
  window.togglePwd = (id, btn) => {
    const inp = document.getElementById(id);
    const isText = inp.type === 'text';
    inp.type = isText ? 'password' : 'text';
    btn.style.opacity = isText ? '0.6' : '1';
  };

  /* ── Password strength ───────────────────────── */
  window.checkStr = (val) => {
    const fill  = document.getElementById('strFill');
    const label = document.getElementById('strLabel');
    if (!fill || !label) return;
    let s = 0;
    if (val.length >= 8)  s++;
    if (val.length >= 12) s++;
    if (/[A-Z]/.test(val)) s++;
    if (/[0-9]/.test(val)) s++;
    if (/[^A-Za-z0-9]/.test(val)) s++;
    const cfg = [
      {w:'15%', c:'#f85149', t:'Very Weak'},
      {w:'30%', c:'#e3b341', t:'Weak'},
      {w:'55%', c:'#e3b341', t:'Fair'},
      {w:'78%', c:'#388bfd', t:'Good'},
      {w:'100%',c:'#2ea44f', t:'Strong'},
    ][Math.min(s,4)];
    fill.style.width      = val ? cfg.w : '0%';
    fill.style.background = cfg.c;
    label.textContent     = val ? `Strength: ${cfg.t}` : '';
    label.style.color     = cfg.c;
  };

  /* ── Auto dismiss alerts ─────────────────────── */
  document.querySelectorAll('.alert').forEach(a => {
    setTimeout(() => {
      a.style.transition = 'opacity 0.4s, transform 0.4s';
      a.style.opacity    = '0';
      a.style.transform  = 'translateY(-4px)';
      setTimeout(() => a.remove(), 420);
    }, 5000);
  });

  /* ── Storage bar entrance animation ─────────── */
  const fill = document.querySelector('.sb-storage-fill');
  if (fill) {
    const target = fill.style.width;
    fill.style.width = '0';
    requestAnimationFrame(() => setTimeout(() => fill.style.width = target, 100));
  }

  /* ── Stat cards entrance ─────────────────────── */
  document.querySelectorAll('.stat-card').forEach((c, i) => {
    c.style.opacity   = '0';
    c.style.transform = 'translateY(12px)';
    c.style.transition= 'opacity 0.4s ease, transform 0.4s ease';
    setTimeout(() => { c.style.opacity = '1'; c.style.transform = 'none'; }, 100 + i * 70);
  });

  /* ── File cards entrance ─────────────────────── */
  document.querySelectorAll('.file-card').forEach((c, i) => {
    c.style.opacity   = '0';
    c.style.transform = 'scale(0.96)';
    c.style.transition= 'opacity 0.35s ease, transform 0.35s ease';
    setTimeout(() => { c.style.opacity = '1'; c.style.transform = 'none'; }, 80 + i * 40);
  });

  /* ── Vercel direct-to-storage encrypted upload ───────── */
  const uploadForm = document.getElementById('uploadForm');
  if (uploadForm && uploadForm.dataset.vercel === '1') {
    uploadForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const input = document.getElementById('fileInput');
      const file = input?.files?.[0];
      if (!file) return;
      const submit = uploadForm.querySelector('button[type="submit"]');
      if (file.size > 100 * 1024 * 1024) { alert('File too large. Maximum is 100 MB.'); return; }
      try {
        if (submit) { submit.disabled = true; submit.textContent = 'Encrypting & uploading…'; }
        const prep = await fetch('/upload/prepare', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({name: file.name, size: file.size, type: file.type})
        });
        const prepData = await prep.json();
        if (!prep.ok || !prepData.ok) throw new Error(prepData.error || 'Unable to prepare upload.');

        const keyBytes = base64ToBytes(prepData.key);
        const ivBytes = base64ToBytes(prepData.iv);
        const cryptoKey = await crypto.subtle.importKey('raw', keyBytes, {name:'AES-CBC'}, false, ['encrypt']);
        const plain = await file.arrayBuffer();
        const encrypted = await crypto.subtle.encrypt({name:'AES-CBC', iv:ivBytes}, cryptoKey, plain);
        const encryptedBlob = new Blob([encrypted], {type:'application/octet-stream'});

        const form = new FormData();
        form.append('', encryptedBlob, prepData.stored_name);
        const uploadResponse = await fetch(prepData.signed_url, {method:'PUT', body:form});
        if (!uploadResponse.ok) {
          const text = await uploadResponse.text();
          throw new Error('Storage upload failed: ' + text.slice(0,200));
        }

        const done = await fetch('/upload/complete', {
          method:'POST', headers:{'Content-Type':'application/json'},
          body:JSON.stringify({stored_name:prepData.stored_name})
        });
        const doneData = await done.json();
        if (!done.ok || !doneData.ok) throw new Error(doneData.error || 'Upload finalization failed.');
        window.location.href = '/dashboard';
      } catch (err) {
        console.error(err);
        alert(err.message || 'Upload failed.');
        if (submit) { submit.disabled = false; submit.textContent = 'Encrypt & Upload'; }
      }
    });
  }

  function base64ToBytes(value) {
    const bin = atob(value);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function showToast(title, msg, type) {
    const t = document.createElement('div');
    t.className = `alert alert-${type || 'info'}`;
    t.style.cssText = 'position:fixed;bottom:24px;right:24px;z-index:9999;max-width:320px;box-shadow:0 8px 32px rgba(0,0,0,0.5);animation:alertIn 0.3s ease;';
    t.innerHTML = `<span class="alert-dot"></span><div><b style="display:block;margin-bottom:2px">${title}</b>${msg}</div>`;
    document.body.appendChild(t);
    setTimeout(() => { t.style.opacity='0'; t.style.transform='translateY(8px)'; t.style.transition='all 0.4s'; setTimeout(()=>t.remove(),400); }, 4000);
  }

  /* ── Notification polling (serverless-safe) ──────── */
  if (document.querySelector('.notif-wrap')) {
    setInterval(async () => {
      try {
        const res = await fetch('/notifications/poll', {headers:{'Accept':'application/json'}});
        if (!res.ok) return;
        const data = await res.json();
        const badge = document.querySelector('.notif-badge');
        if (data.unread_count > 0) {
          const btn = document.getElementById('notifBtn');
          if (btn && !badge) { const b=document.createElement('span'); b.className='notif-badge'; b.textContent=data.unread_count; btn.appendChild(b); }
          else if (badge) badge.textContent=data.unread_count;
        } else if (badge) badge.remove();
      } catch (_) {}
    }, 15000);
  }

  /* ── Sidebar mobile close on outside click ──── */
  document.addEventListener('click', e => {
    const sb = document.getElementById('sidebar');
    if (sb && sb.classList.contains('open') && !sb.contains(e.target)) {
      const menuBtn = document.querySelector('.menu-btn');
      if (menuBtn && !menuBtn.contains(e.target)) sb.classList.remove('open');
    }
  });

});
