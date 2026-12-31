(function () {
  'use strict';
  const SUPABASE_URL = 'https://qdbjbnktvilqvlmxzuvp.supabase.co';
  const SUPABASE_KEY = 'sb_publishable_1m_N9kVxzzu8pSfdzKJpSw_GVyyGVjW';
  let clientPromise;
  function loadClient() {
    if (window.__mdBootClient) return Promise.resolve(window.__mdBootClient);
    if (clientPromise) return clientPromise;
    clientPromise = new Promise((resolve, reject) => {
      const sources = [
        'https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2',
        'https://unpkg.com/@supabase/supabase-js@2'
      ];
      const next = i => {
        if (window.supabase && window.supabase.createClient) {
          try {
            window.__mdBootClient = window.supabase.createClient(SUPABASE_URL, SUPABASE_KEY, {
              auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: true }
            });
            resolve(window.__mdBootClient);
          } catch (e) { reject(e); }
          return;
        }
        if (i >= sources.length) { reject(new Error('The secure sign-in library could not load. Check your internet connection.')); return; }
        const script = document.createElement('script');
        script.src = sources[i];
        script.async = true;
        script.onload = () => next(i + 1);
        script.onerror = () => next(i + 1);
        document.head.appendChild(script);
      };
      next(0);
    });
    return clientPromise;
  }
  function showFallbackAccount() {
    const backdrop = document.getElementById('modalBackdrop');
    const body = document.getElementById('modalBody');
    if (!backdrop || !body) {
      const gate = document.getElementById('authGate');
      const actions = document.getElementById('authGateActions');
      if (gate && actions) actions.innerHTML = '<p style="color:#fca5a5">Account window could not open. Reload MY DESIRE and try again.</p>';
      return;
    }
    body.innerHTML = '<h3 style="margin-bottom:8px">MY DESIRE Account</h3><p style="font-size:12px;color:#94a3b8;margin-bottom:12px">Sign in or create your free account.</p><label>Email</label><input class="input" id="mdBootEmail" type="email" autocomplete="email" placeholder="Your email" style="margin:7px 0"><label>Password</label><input class="input" id="mdBootPassword" type="password" autocomplete="current-password" placeholder="Password" style="margin:7px 0"><label id="mdBootNameLabel" style="display:none">Full name</label><input class="input" id="mdBootName" placeholder="Your full name" style="display:none;margin:7px 0"><p id="mdBootStatus" role="status" style="font-size:12px;color:#fbbf24;margin:8px 0"></p><button class="btn-primary" id="mdBootLogin">Log in</button><button class="btn-secondary" id="mdBootSignup" style="width:100%;margin-top:8px">Create free account</button><button class="btn-secondary" id="mdBootClose" style="width:100%;margin-top:8px">Close</button>';
    backdrop.classList.add('open');
    const status = document.getElementById('mdBootStatus');
    const setStatus = message => { if (status) status.textContent = message; };
    document.getElementById('mdBootClose').onclick = () => backdrop.classList.remove('open');
    document.getElementById('mdBootSignup').onclick = () => {
      document.getElementById('mdBootNameLabel').style.display = 'block';
      document.getElementById('mdBootName').style.display = 'block';
      document.getElementById('mdBootLogin').textContent = 'Create account';
      document.getElementById('mdBootLogin').onclick = async () => {
        const email = document.getElementById('mdBootEmail').value.trim();
        const password = document.getElementById('mdBootPassword').value;
        const name = document.getElementById('mdBootName').value.trim();
        if (!email || password.length < 6 || !name) { setStatus('Enter your email, a password of at least 6 characters, and your full name.'); return; }
        setStatus('Connecting securely…');
        try {
          const c = await loadClient();
          const {data,error} = await c.auth.signUp({email,password,options:{data:{full_name:name}}});
          if (error) throw error;
          if (data.session) location.reload();
          else setStatus('Account created. Confirm your email, then return here to log in.');
        } catch (e) { setStatus(e.message || 'Registration failed.'); }
      };
      setStatus('Enter your name, then tap Create account.');
    };
    document.getElementById('mdBootLogin').onclick = async () => {
      const email = document.getElementById('mdBootEmail').value.trim();
      const password = document.getElementById('mdBootPassword').value;
      if (!email || !password) { setStatus('Enter your email and password.'); return; }
      setStatus('Connecting securely…');
      try {
        const c = await loadClient();
        const {error} = await c.auth.signInWithPassword({email,password});
        if (error) throw error;
        location.reload();
      } catch (e) { setStatus(e.message || 'Login failed.'); }
    };
  }
  function openAccountSafely() {
    try {
      if (typeof window.openAccount === 'function') {
        window.openAccount();
        const backdrop = document.getElementById('modalBackdrop');
        if (backdrop && backdrop.classList.contains('open')) return;
      }
    } catch (e) { console.error('MY DESIRE account screen fallback:', e); }
    showFallbackAccount();
  }
  document.addEventListener('click', function (event) {
    const target = event.target && event.target.closest
      ? event.target.closest('#authGateActions button, [onclick*="openAccount"]')
      : null;
    if (!target) return;
    event.preventDefault();
    event.stopPropagation();
    if (event.stopImmediatePropagation) event.stopImmediatePropagation();
    openAccountSafely();
  }, true);
  window.addEventListener('error', function (event) {
    console.error('MY DESIRE frontend script error:', event.message, event.filename, event.lineno);
  });
})();