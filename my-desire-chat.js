(function () {
  'use strict';
  const $ = (id) => document.getElementById(id);
  let activeConversation = null;
  let activePeerName = '';
  let channel = null;
  let seen = new Set();
  let deviceId = localStorage.getItem('md_chat_device_id');
  if (!deviceId) {
    deviceId = (crypto.randomUUID ? crypto.randomUUID() : 'device-' + Date.now() + '-' + Math.random().toString(36).slice(2));
    localStorage.setItem('md_chat_device_id', deviceId);
  }
  let devicePrivateKey = null;
  let devicePublicKey = null;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  function status(message) { if ($('mdChatStatus')) $('mdChatStatus').textContent = message || ''; }
  function safeError(error) { return error && error.message ? error.message : 'Please try again.'; }
  function b64(bytes) {
    let binary = '';
    new Uint8Array(bytes).forEach((b) => { binary += String.fromCharCode(b); });
    return btoa(binary);
  }
  function unb64(value) {
    const binary = atob(value);
    return Uint8Array.from(binary, (c) => c.charCodeAt(0));
  }
  function openKeyDb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open('my-desire-private-chat-keys', 1);
      req.onupgradeneeded = () => req.result.createObjectStore('keys');
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }
  async function keyDbGet(key) {
    const db = await openKeyDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction('keys', 'readonly');
      const req = tx.objectStore('keys').get(key);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
      tx.oncomplete = () => db.close();
    });
  }
  async function keyDbPut(key, value) {
    const db = await openKeyDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction('keys', 'readwrite');
      tx.objectStore('keys').put(value, key);
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onerror = () => reject(tx.error);
    });
  }
  async function initDevice() {
    if (!window.crypto || !crypto.subtle || !window.indexedDB) throw new Error('This browser does not support secure device-key storage. Update Chrome and use HTTPS.');
    const saved = await keyDbGet('device:' + deviceId);
    if (saved && saved.privateKey && saved.publicKey) {
      devicePrivateKey = saved.privateKey;
      devicePublicKey = saved.publicKey;
    } else {
      const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
      const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
      devicePrivateKey = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
      devicePublicKey = b64(await crypto.subtle.exportKey('raw', pair.publicKey));
      await keyDbPut('device:' + deviceId, { privateKey: devicePrivateKey, publicKey: devicePublicKey });
    }
    const { error } = await myDesireClient.from('confidential_e2ee_devices').upsert({
      user_id: myDesireUser.id, device_id: deviceId, public_key: devicePublicKey, updated_at: new Date().toISOString()
    }, { onConflict: 'user_id,device_id' });
    if (error) throw error;
  }
  async function deriveWrapKey(privateKey, peerPublic) {
    const peer = await crypto.subtle.importKey('raw', unb64(peerPublic), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, privateKey, 256);
    const material = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey({
      name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32),
      info: encoder.encode('MY-DESIRE-CHAT-KEY-WRAP-v1')
    }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function encryptMessage(plain, conversationId) {
    const { data: members, error: memberError } = await myDesireClient.from('confidential_conversation_members')
      .select('user_id').eq('conversation_id', conversationId).is('left_at', null);
    if (memberError) throw memberError;
    const memberIds = Array.from(new Set((members || []).map((m) => m.user_id)));
    if (!memberIds.includes(myDesireUser.id)) throw new Error('You are no longer a member of this conversation.');
    const { data: devices, error: deviceError } = await myDesireClient.from('confidential_e2ee_devices')
      .select('user_id,device_id,public_key').in('user_id', memberIds);
    if (deviceError) throw deviceError;
    const recipients = (devices || []).filter((d) => d.public_key);
    for (const userId of memberIds) {
      if (!recipients.some((d) => d.user_id === userId)) {
        throw new Error('Every participant must open MY DESIRE Chat on their device once before encrypted messages can be sent.');
      }
    }
    if (!recipients.some((d) => d.user_id === myDesireUser.id && d.device_id === deviceId)) {
      throw new Error('This device key is not registered. Reopen Chat and try again.');
    }
    const contentKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    const rawContentKey = await crypto.subtle.exportKey('raw', contentKey);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, contentKey, encoder.encode(plain));
    const envelopes = [];
    for (const recipient of recipients) {
      const ephemeral = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
      const ephemeralPublic = b64(await crypto.subtle.exportKey('raw', ephemeral.publicKey));
      const wrapKey = await deriveWrapKey(ephemeral.privateKey, recipient.public_key);
      const wrapNonce = crypto.getRandomValues(new Uint8Array(12));
      const wrapped = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: wrapNonce }, wrapKey, rawContentKey);
      envelopes.push({
        user_id: recipient.user_id, device_id: recipient.device_id,
        ephemeral_public_key: ephemeralPublic, nonce: b64(wrapNonce), wrapped_key: b64(wrapped)
      });
    }
    return { ciphertext: b64(ciphertext), nonce: b64(nonce), key_envelopes: envelopes };
  }
  async function decryptMessage(message) {
    const envelope = (message.key_envelopes || []).find((item) => item.user_id === myDesireUser.id && item.device_id === deviceId);
    if (!envelope) return '[This device does not have an encryption key for this message]';
    const wrapKey = await deriveWrapKey(devicePrivateKey, envelope.ephemeral_public_key);
    const rawKey = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(envelope.nonce) }, wrapKey, unb64(envelope.wrapped_key));
    const contentKey = await crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['decrypt']);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(message.nonce) }, contentKey, unb64(message.ciphertext));
    return decoder.decode(plain);
  }
  function appendMessage(message, plain) {
    if (!message || !message.id || seen.has(message.id)) return;
    seen.add(message.id);
    const list = $('mdChatMessages');
    if (!list) return;
    const empty = list.querySelector('[data-md-chat-empty]');
    if (empty) empty.remove();
    const bubble = document.createElement('div');
    bubble.className = 'md-chat-bubble' + (message.sender_id === myDesireUser.id ? ' mine' : '');
    const author = document.createElement('b');
    author.textContent = message.sender_id === myDesireUser.id ? 'You' : activePeerName;
    const body = document.createElement('div');
    body.textContent = plain;
    const time = document.createElement('small');
    time.textContent = message.created_at ? new Date(message.created_at).toLocaleString() : 'Just now';
    bubble.append(author, body, time);
    list.appendChild(bubble);
    list.scrollTop = list.scrollHeight;
  }
  async function receiveMessage(message) {
    try { appendMessage(message, await decryptMessage(message)); }
    catch (error) { console.error('Private message decryption failed:', error); appendMessage(message, '[Unable to decrypt on this device]'); }
  }
  async function stopRealtime() {
    if (channel && myDesireClient) {
      try { await myDesireClient.removeChannel(channel); } catch (e) { console.warn(e); }
    }
    channel = null;
  }
  async function openConversation(conversationId, peerName) {
    activeConversation = conversationId;
    activePeerName = peerName || 'MY DESIRE member';
    $('mdChatThreadTitle').textContent = activePeerName;
    $('mdChatThread').hidden = false;
    $('mdChatHome').hidden = true;
    $('mdChatMessages').innerHTML = '<div class="md-chat-empty" data-md-chat-empty>Loading encrypted messages…</div>';
    $('mdChatMessageStatus').textContent = 'Connecting securely…';
    await stopRealtime();
    seen = new Set();
    await initDevice();
    channel = myDesireClient.channel('my-desire-private:' + conversationId)
      .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'confidential_messages', filter: 'conversation_id=eq.' + conversationId },
        (payload) => { if (payload && payload.new) receiveMessage(payload.new); })
      .subscribe(async (state) => {
        if (state === 'SUBSCRIBED') {
          $('mdChatMessageStatus').textContent = 'End-to-end encrypted · connected';
          const { data, error } = await myDesireClient.from('confidential_messages')
            .select('id,sender_id,ciphertext,nonce,key_envelopes,created_at')
            .eq('conversation_id', conversationId).order('created_at', { ascending: true }).limit(100);
          if (error) { $('mdChatMessageStatus').textContent = 'Message history unavailable: ' + error.message; return; }
          for (const message of (data || [])) await receiveMessage(message);
        } else if (state === 'CHANNEL_ERROR' || state === 'TIMED_OUT') {
          $('mdChatMessageStatus').textContent = 'Realtime connection unavailable. Check Supabase Realtime publication.';
        }
      });
  }
  async function findUsers() {
    const query = ($('mdChatUserSearch').value || '').trim().replace(/^@/, '');
    const output = $('mdChatSearchResults');
    if (!query) { output.textContent = 'Enter a username to search.'; return; }
    output.textContent = 'Searching…';
    const { data, error } = await myDesireClient.from('profiles').select('id,username,full_name').ilike('username', query).limit(10);
    if (error) { output.textContent = 'Search failed: ' + error.message; return; }
    renderPeople(data || [], output, 'No matching username found.');
  }
  function renderPeople(people, output, emptyText) {
    output.replaceChildren();
    if (!people.length) { output.textContent = emptyText; return; }
    people.forEach((person) => {
      if (person.id === myDesireUser.id) return;
      const row = document.createElement('div');
      row.className = 'md-chat-person';
      const label = document.createElement('span');
      label.textContent = (person.full_name || person.username || 'MY DESIRE member') + (person.username ? ' · @' + person.username : '');
      const button = document.createElement('button');
      button.type = 'button'; button.textContent = 'Message';
      button.addEventListener('click', () => startDirect(person.id, person.full_name || person.username || 'Private chat'));
      row.append(label, button); output.appendChild(row);
    });
  }
  async function findByPhone() {
    const country = $('mdChatCountry').value;
    const local = ($('mdChatPhone').value || '').replace(/\D/g, '').replace(/^0+/, '');
    const output = $('mdChatPhoneResults');
    if (local.length < 7 || local.length > 14) { output.textContent = 'Enter a valid phone number.'; return; }
    output.textContent = 'Searching securely…';
    const { data, error } = await myDesireClient.rpc('my_desire_confidential_find_phone', { p_phone_e164: country + local });
    if (error) { output.textContent = 'Phone lookup failed: ' + error.message; return; }
    renderPeople(data || [], output, 'No discoverable MY DESIRE account was found for that number.');
  }
  async function startDirect(otherUserId, label) {
    if (otherUserId === myDesireUser.id) return;
    status('Creating private conversation…');
    try {
      const { data: mine, error: mineError } = await myDesireClient.from('confidential_conversation_members')
        .select('conversation_id').eq('user_id', myDesireUser.id).is('left_at', null);
      if (mineError) throw mineError;
      for (const item of mine || []) {
        const { data: peer } = await myDesireClient.from('confidential_conversation_members')
          .select('conversation_id').eq('conversation_id', item.conversation_id).eq('user_id', otherUserId).is('left_at', null).maybeSingle();
        if (peer) {
          const { data: existing } = await myDesireClient.from('confidential_conversations')
            .select('id,conversation_type').eq('id', item.conversation_id).maybeSingle();
          if (existing && existing.conversation_type === 'direct') { await openConversation(existing.id, label); return; }
        }
      }
      const { data: conversation, error: createError } = await myDesireClient.from('confidential_conversations')
        .insert({ conversation_type: 'direct', created_by: myDesireUser.id }).select('id').single();
      if (createError) throw createError;
      const { error: ownerError } = await myDesireClient.from('confidential_conversation_members')
        .insert({ conversation_id: conversation.id, user_id: myDesireUser.id, member_role: 'owner' });
      if (ownerError) throw ownerError;
      const { error: peerError } = await myDesireClient.from('confidential_conversation_members')
        .insert({ conversation_id: conversation.id, user_id: otherUserId, member_role: 'member' });
      if (peerError) throw peerError;
      await loadConversations();
      await openConversation(conversation.id, label);
    } catch (error) { status('Could not start chat: ' + safeError(error)); }
  }
  async function loadConversations() {
    const list = $('mdChatConversationList');
    if (!myDesireClient || !myDesireUser) { list.textContent = 'Sign in to use private chat.'; return; }
    status('Loading conversations…');
    const { data: memberships, error } = await myDesireClient.from('confidential_conversation_members')
      .select('conversation_id').eq('user_id', myDesireUser.id).is('left_at', null);
    if (error) { list.textContent = 'Could not load chats: ' + error.message; status(''); return; }
    const ids = (memberships || []).map((m) => m.conversation_id);
    if (!ids.length) { list.textContent = 'No private conversations yet. Search for a member above to start one.'; status(''); return; }
    const { data: conversations, error: convError } = await myDesireClient.from('confidential_conversations')
      .select('id,conversation_type,title,created_by,updated_at').in('id', ids).order('updated_at', { ascending: false });
    if (convError) { list.textContent = 'Could not load conversations: ' + convError.message; status(''); return; }
    list.replaceChildren();
    for (const conversation of conversations || []) {
      const { data: peers } = await myDesireClient.from('confidential_conversation_members')
        .select('user_id').eq('conversation_id', conversation.id).is('left_at', null);
      const other = (peers || []).find((p) => p.user_id !== myDesireUser.id);
      let label = conversation.title || 'Private conversation';
      if (other) {
        const { data: profile } = await myDesireClient.from('profiles').select('username,full_name').eq('id', other.user_id).maybeSingle();
        if (profile) label = profile.full_name || (profile.username ? '@' + profile.username : label);
      }
      const row = document.createElement('button');
      row.type = 'button'; row.className = 'md-chat-conversation';
      const title = document.createElement('b'); title.textContent = label;
      const detail = document.createElement('small'); detail.textContent = conversation.conversation_type === 'group' ? 'Group chat' : 'Private chat';
      row.append(title, detail);
      row.addEventListener('click', () => openConversation(conversation.id, label));
      list.appendChild(row);
    }
    status((conversations || []).length + ' conversation(s)');
  }
  async function sendMessage() {
    const input = $('mdChatComposer');
    const text = (input.value || '').trim();
    if (!text || !activeConversation) return;
    const button = $('mdChatSend');
    button.disabled = true; button.textContent = 'Encrypting…';
    try {
      const payload = await encryptMessage(text, activeConversation);
      const { data, error } = await myDesireClient.from('confidential_messages').insert({
        conversation_id: activeConversation, sender_id: myDesireUser.id,
        ciphertext: payload.ciphertext, nonce: payload.nonce, key_envelopes: payload.key_envelopes,
        encryption_version: 2, client_message_id: crypto.randomUUID()
      }).select('id,sender_id,ciphertext,nonce,key_envelopes,created_at').single();
      if (error) throw error;
      input.value = '';
      await receiveMessage(data);
      $('mdChatMessageStatus').textContent = 'Encrypted message sent.';
    } catch (error) {
      $('mdChatMessageStatus').textContent = 'Message not sent: ' + safeError(error);
    } finally { button.disabled = false; button.textContent = 'Send'; }
  }
  function showChatThread() {
    $('mdChatThread').hidden = false; $('mdChatHome').hidden = true;
  }
  function closeChatThread() {
    activeConversation = null; stopRealtime();
    $('mdChatThread').hidden = true; $('mdChatHome').hidden = false;
  }
  function openChatScreen() {
    if (!myDesireClient || !myDesireUser) { status('Sign in to MY DESIRE first.'); return; }
    loadConversations();
  }
  document.addEventListener('click', (event) => {
    const action = event.target.closest('[data-md-chat-action]');
    if (!action) return;
    const name = action.getAttribute('data-md-chat-action');
    if (name === 'find-user') findUsers();
    if (name === 'find-phone') findByPhone();
    if (name === 'send') sendMessage();
    if (name === 'back') closeChatThread();
    if (name === 'refresh') loadConversations();
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && event.target && event.target.id === 'mdChatComposer') {
      event.preventDefault(); sendMessage();
    }
  });
  document.addEventListener('DOMContentLoaded', () => {
    const chatNav = $('nav-chat');
    if (chatNav) chatNav.addEventListener('click', openChatScreen);
  });
  window.mdOpenPrivateChat = openChatScreen;
})();