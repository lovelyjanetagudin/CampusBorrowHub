import {
  supabase,
  isSupabaseConfigured,
  formatSupabaseError
} from './supabaseClient.js';

// ---------- local storage fallback helpers ----------
const mem = {};
const ls = {
  get(k, d) {
    try {
      const v = localStorage.getItem(k);
      return v ? JSON.parse(v) : (k in mem ? mem[k] : d);
    } catch {
      return k in mem ? mem[k] : d;
    }
  },
  set(k, v) {
    mem[k] = v;
    try {
      localStorage.setItem(k, JSON.stringify(v));
    } catch {}
  }
};

// ---------- formatting & sanitization ----------
const esc = s =>
  String(s ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  }[c]));

const safePhoto = src => {
  if (!src || typeof src !== 'string') return '';
  if (/^data:image\/(jpeg|png|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(src)) return src;
  if (/^https:\/\/[^\s"'<>]+$/.test(src)) return src;
  return '';
};

const fmt = t =>
  t ? new Date(t).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—';

const today = () =>
  new Date(Date.now() - new Date().getTimezoneOffset() * 6e4).toISOString().slice(0, 10);

const formatBirthDateInput = value => {
  const digits = value.replace(/\D/g, '').slice(0, 8);
  if (digits.length <= 2) return digits;
  if (digits.length <= 4) return `${digits.slice(0, 2)}/${digits.slice(2)}`;
  return `${digits.slice(0, 2)}/${digits.slice(2, 4)}/${digits.slice(4)}`;
};

const birthDateToISO = value => {
  const match = /^(0[1-9]|1[0-2])\/(0[1-9]|[12]\d|3[01])\/(\d{4})$/.exec(value);
  if (!match) return '';

  const [, monthText, dayText, yearText] = match;
  const month = Number(monthText);
  const day = Number(dayText);
  const year = Number(yearText);
  const date = new Date(0);
  date.setFullYear(year, month - 1, day);
  date.setHours(0, 0, 0, 0);

  const latestAllowed = new Date();
  latestAllowed.setHours(0, 0, 0, 0);
  if (
    date.getFullYear() !== year ||
    date.getMonth() !== month - 1 ||
    date.getDate() !== day ||
    date > latestAllowed
  ) {
    return '';
  }

  return `${yearText}-${monthText}-${dayText}`;
};

// ---------- password hashing (Web Crypto PBKDF2 with legacy fallback) ----------
const hex = buf =>
  Array.from(new Uint8Array(buf))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');

const fromHex = str => {
  const bytes = new Uint8Array(str.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(str.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
};

async function hashSecret(plain) {
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(plain),
      'PBKDF2',
      false,
      ['deriveBits']
    );
    const derived = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
      keyMaterial,
      256
    );
    return `pbkdf2$${hex(salt)}$${hex(derived)}`;
  }
  return plain;
}

async function verifySecret(plain, stored) {
  if (!stored) return false;
  if (stored.startsWith('pbkdf2$') && typeof crypto !== 'undefined' && crypto.subtle) {
    const parts = stored.split('$');
    if (parts.length !== 3) return false;
    const salt = fromHex(parts[1]);
    const expected = parts[2];
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(plain),
      'PBKDF2',
      false,
      ['deriveBits']
    );
    const derived = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
      keyMaterial,
      256
    );
    const actual = hex(derived);
    if (actual.length !== expected.length) return false;
    let diff = 0;
    for (let i = 0; i < actual.length; i++) {
      diff |= actual.charCodeAt(i) ^ expected.charCodeAt(i);
    }
    return diff === 0;
  }
  return plain === stored;
}

// ---------- default seed items ----------
const DEFAULT_ITEMS = [
  { id: 1, name: 'Laptop', emoji: 'laptop', stock: 5 },
  { id: 2, name: 'Digital Camera', emoji: 'camera', stock: 2 },
  { id: 3, name: 'Projector', emoji: 'projector', stock: 2 },
  { id: 4, name: 'USB Microphone', emoji: 'mic', stock: 4 },
  { id: 5, name: 'Camera Tripod', emoji: 'tripod', stock: 3 },
  { id: 7, name: 'Speaker', emoji: 'speaker', stock: 3 },
  { id: 8, name: 'Calculator', emoji: 'calculator', stock: 5 }
];

// ---------- application state ----------
const state = {
  users: [],
  items: [],
  requests: [],
  logs: [],
  cfg: { low: 2, seq: 411 },
  ready: false,
  usingSupabase: false,
  dbWarning: ''
};

let view = 'login';
let me = null;
let flash = null;
let query = '';
let reqSearch = '';
let tab = 'overview';
let signupPhoto = '';
let forgotFrom = 'login';
let reqFilter = 'All';
let confirmKey = '';
let busy = false;
let passwordPanelOpen = false;
let bannerDismissed = false;
let recoveryEmail = '';
let unconfirmedEmail = '';

// ---------- row mappers ----------
const mapUserFromDb = r => ({
  id: r.id,
  name: r.name,
  email: r.email,
  pw: r.pw,
  role: r.role || 'user',
  photo: r.photo || '',
  pwChanged: r.pw_changed ?? null,
  notice: Boolean(r.notice)
});

const mapUserToDb = u => ({
  id: u.id,
  name: u.name,
  email: u.email,
  pw: u.pw,
  role: u.role || 'user',
  photo: u.photo || '',
  pw_changed: u.pwChanged ?? null,
  notice: Boolean(u.notice)
});

const mapItemFromDb = r => ({
  id: Number(r.id),
  name: r.name,
  emoji: r.emoji || 'box',
  stock: Number(r.stock ?? 0)
});

const requestQuantity = request => {
  const quantity = Number(request.quantity);
  return Number.isInteger(quantity) && quantity > 0 ? quantity : 1;
};

const mapReqFromDb = r => ({
  id: r.id,
  no: Number(r.no),
  uid: r.uid,
  uname: r.uname,
  item: r.item,
  itemId: r.item_id != null ? Number(r.item_id) : null,
  quantity: requestQuantity(r),
  due: r.due,
  at: Number(r.at),
  status: r.status,
  stockReserved: Boolean(r.stock_reserved),
  odLogged: Boolean(r.od_logged)
});

const mapReqToDb = r => ({
  id: r.id,
  no: r.no,
  uid: r.uid,
  uname: r.uname,
  item: r.item,
  item_id: r.itemId,
  due: r.due,
  at: r.at,
  status: r.status,
  stock_reserved: Boolean(r.stockReserved),
  od_logged: Boolean(r.odLogged)
});

// ---------- local fallback storage ----------
function loadLocalState() {
  if (!ls.get('cbh_users')) ls.set('cbh_users', []);
  if (!ls.get('cbh_items')) ls.set('cbh_items', DEFAULT_ITEMS);
  if (!ls.get('cbh_requests')) ls.set('cbh_requests', []);
  if (!ls.get('cbh_log')) ls.set('cbh_log', []);
  const cfg = ls.get('cbh_cfg', {});
  state.users = ls.get('cbh_users', []);
  state.items = ls.get('cbh_items', DEFAULT_ITEMS);
  state.requests = ls.get('cbh_requests', []);
  state.logs = ls.get('cbh_log', []);
  state.cfg = {
    low: typeof cfg.low === 'number' ? cfg.low : 2,
    seq: typeof cfg.seq === 'number' ? cfg.seq : ls.get('cbh_seq', 411)
  };
}

function saveLocalFallback() {
  ls.set('cbh_users', state.users);
  ls.set('cbh_items', state.items);
  ls.set('cbh_requests', state.requests);
  ls.set('cbh_log', state.logs.slice(-100));
  ls.set('cbh_cfg', state.cfg);
}

// ---------- Supabase & DB operations ----------
async function setConfigValue(key, value) {
  if (!state.usingSupabase) {
    if (key === 'low') state.cfg.low = value;
    if (key === 'seq') state.cfg.seq = value;
    saveLocalFallback();
    return;
  }
  const { error } = await supabase
    .from('config')
    .upsert({ key, value, updated_at: new Date().toISOString() }, { onConflict: 'key' });
  if (error) throw error;
}

async function addLog(text) {
  const entry = { t: Date.now(), text };
  if (!state.usingSupabase) {
    state.logs.push(entry);
    state.logs = state.logs.slice(-100);
    saveLocalFallback();
    return;
  }
  const { data, error } = await supabase
    .from('activity_logs')
    .insert({ t: entry.t, text: entry.text })
    .select('id, t, text')
    .single();
  if (error) throw error;
  if (data) {
    state.logs.push({ id: data.id, t: Number(data.t), text: data.text });
    state.logs = state.logs.slice(-100);
  }
}

async function loadFromSupabase() {
  const [uRes, iRes, rRes, cRes, lRes] = await Promise.all([
    supabase.from('users').select('*').order('created_at', { ascending: true }),
    supabase.from('items').select('*').order('id', { ascending: true }),
    supabase.from('requests').select('*').order('at', { ascending: true }),
    supabase.from('config').select('*'),
    supabase.from('activity_logs').select('*').order('t', { ascending: false }).limit(100)
  ]);

  const firstErr = uRes.error || iRes.error || rRes.error || cRes.error || lRes.error;
  if (firstErr) throw firstErr;

  const cfgMap = {};
  (cRes.data || []).forEach(row => {
    cfgMap[row.key] = row.value;
  });

  state.users = (uRes.data || []).map(mapUserFromDb);
  state.items = (iRes.data || []).map(mapItemFromDb);
  state.requests = (rRes.data || []).map(mapReqFromDb);
  state.logs = (lRes.data || [])
    .map(l => ({ id: l.id, t: Number(l.t), text: l.text }))
    .reverse();
  state.cfg = {
    low: typeof cfgMap.low === 'number' ? cfgMap.low : 2,
    seq: typeof cfgMap.seq === 'number' ? cfgMap.seq : 411
  };

  if (!cfgMap.seeded && state.items.length === 0) {
    const { data: seededItems, error: seedErr } = await supabase
      .from('items')
      .insert(DEFAULT_ITEMS)
      .select('*');
    if (!seedErr && seededItems) {
      state.items = seededItems.map(mapItemFromDb);
    }
    await supabase
      .from('config')
      .upsert(
        [
          { key: 'low', value: 2 },
          { key: 'seq', value: 411 },
          { key: 'seeded', value: true }
        ],
        { onConflict: 'key' }
      );
  }
}

async function initData() {
  const hashStr = window.location.hash || '';
  const searchStr = window.location.search || '';
  const isRecoveryRedirect =
    hashStr.includes('type=recovery') || searchStr.includes('type=recovery');
  const isSignupRedirect =
    hashStr.includes('type=signup') || searchStr.includes('type=signup');

  if (isSupabaseConfigured() && supabase) {
    supabase.auth.onAuthStateChange((event, session) => {
      if (event === 'PASSWORD_RECOVERY') {
        recoveryEmail = session?.user?.email || '';
        view = 'recovery';
        if (window.location.hash || window.location.search.includes('code=')) {
          window.history.replaceState({}, '', window.location.pathname);
        }
        if (state.ready) render();
      } else if (event === 'SIGNED_IN' && isSignupRedirect) {
        setFlash('ok', 'Your Gmail is verified! You can now log in.');
        if (window.location.hash || window.location.search.includes('code=')) {
          window.history.replaceState({}, '', window.location.pathname);
        }
        if (state.ready && !me) render();
      } else if (event === 'SIGNED_OUT') {
        me = null;
        if (state.ready) {
          resolveRoute(true);
          render();
        }
      }
    });

    state.usingSupabase = true;
    try {
      await loadFromSupabase();
      state.dbWarning = '';
    } catch (err) {
      state.dbWarning = `Supabase connection issue: ${formatSupabaseError(err)}`;
      loadLocalState();
    }
  } else {
    state.usingSupabase = false;
    state.dbWarning = 'Supabase is not configured. Add VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY to your environment.';
    loadLocalState();
  }

  if (isRecoveryRedirect && state.usingSupabase) {
    const { data } = await supabase.auth.getSession();
    recoveryEmail = data?.session?.user?.email || recoveryEmail;
    view = 'recovery';
    window.history.replaceState({}, '', window.location.pathname);
  } else {
    if (state.usingSupabase) {
      const { data, error } = await supabase.auth.getSession();
      if (error) {
        state.dbWarning = `Could not restore your Supabase session: ${formatSupabaseError(error)}`;
      } else if (data.session?.user) {
        try {
          await setAuthenticatedUser(data.session.user);
        } catch (err) {
          state.dbWarning = formatSupabaseError(err);
          const { error: signOutError } = await supabase.auth.signOut();
          if (signOutError) {
            state.dbWarning += ` Sign-out failed: ${formatSupabaseError(signOutError)}`;
          }
        }
      }
    }
    resolveRoute(true);
  }

  await syncOverdue();
  state.ready = true;
  render();
}

async function refreshSilent() {
  if (!state.usingSupabase) return;
  try {
    await loadFromSupabase();
    if (me) {
      const appUser = state.users.find(
        u => u.id === me.id || u.email?.toLowerCase() === me.email?.toLowerCase()
      );
      if (appUser) {
        me = { ...appUser, role: me.role };
      }
    }
  } catch {
    // Keep current cache if background refresh fails
  }
}

// ---------- accessors & state helpers ----------
const users = () => state.users;
const items = () => state.items;
const reqs = () => state.requests;

const cartKey = () => 'cbh_cart_' + (me ? me.id : 'guest');
const getCart = () => {
  const cart = ls.get(cartKey(), []);
  return Array.isArray(cart) ? Array.from(new Set(cart.map(Number).filter(Number.isInteger))) : [];
};
const setCart = c => ls.set(cartKey(), c);

const setFlash = (type, text) => {
  flash = { type, text };
};

const flashHTML = () => {
  if (!flash) return '';
  const f = flash;
  flash = null;
  return `<div class="msg ${f.type}">${f.text}</div>`;
};

const dbBannerHTML = () => {
  if (!state.dbWarning || bannerDismissed) return '';
  return `<div class="msg warn" style="margin-bottom:14px"><button class="btn sm" type="button" data-act="dismiss-banner">Dismiss</button>${esc(state.dbWarning)}</div>`;
};

const go = v => {
  const isStudentView = ['home', 'pieces', 'cart', 'profile'].includes(v);
  if ((v === 'admin' && me?.role !== 'admin') || (isStudentView && me?.role !== 'student')) {
    resolveRoute(true);
    render();
    return;
  }
  confirmKey = '';
  view = v;
  const path = v === 'admin' ? '/admin' : isStudentView ? '/student' : '/';
  if (window.location.pathname !== path) {
    window.history.pushState({}, '', path);
  }
  render();
  window.scrollTo(0, 0);
};

async function setAuthenticatedUser(authUser) {
  const { data: profile, error } = await supabase
    .from('profiles')
    .select('role')
    .eq('id', authUser.id)
    .maybeSingle();
  if (error) throw error;
  if (!profile || !['admin', 'student'].includes(profile.role)) {
    throw new Error('No valid role is assigned to this account. Contact an administrator.');
  }

  const email = authUser.email || '';
  const appUser = state.users.find(
    u => u.email?.toLowerCase() === email.toLowerCase()
  );
  me = {
    ...(appUser || {}),
    id: appUser?.id || authUser.id,
    name: appUser?.name || authUser.user_metadata?.full_name || email,
    email,
    role: profile.role,
    birthDate: authUser.user_metadata?.birth_date || appUser?.birthDate || '',
    photo: appUser?.photo || '',
    pwChanged: appUser?.pwChanged || null,
    notice: Boolean(appUser?.notice)
  };
}

function resolveRoute(replace = false) {
  const path = window.location.pathname.replace(/\/+$/, '') || '/';
  let nextPath = path;

  if (!me) {
    view = 'login';
    nextPath = '/';
  } else if (path === '/admin') {
    if (me.role === 'admin') {
      view = 'admin';
    } else {
      nextPath = '/student';
      view = 'home';
    }
  } else if (path === '/student') {
    if (me.role === 'student') {
      view = 'home';
    } else {
      nextPath = '/admin';
      view = 'admin';
    }
  } else {
    nextPath = me.role === 'admin' ? '/admin' : '/student';
    view = me.role === 'admin' ? 'admin' : 'home';
  }

  if (nextPath !== path) {
    window.history[replace ? 'replaceState' : 'pushState']({}, '', nextPath);
  }
}

const avatar = (u, cls = 'sm-av') => {
  const src = safePhoto(u?.photo);
  return src
    ? `<img class="${cls}" src="${esc(src)}" alt="">`
    : `<span class="${cls}">${ic('user', 18)}</span>`;
};

// ---------- image resize ----------
function readPhoto(file, cb) {
  if (!file) return;
  if (!/^image\//.test(file.type)) {
    setFlash('bad', 'Please choose a valid image file.');
    render();
    return;
  }
  if (file.size > 5 * 1024 * 1024) {
    setFlash('bad', 'Image must be smaller than 5 MB.');
    render();
    return;
  }
  const r = new FileReader();
  r.onload = () => {
    const img = new Image();
    img.onload = () => {
      const s = 200;
      const c = document.createElement('canvas');
      c.width = c.height = s;
      const m = Math.min(img.width, img.height);
      c.getContext('2d').drawImage(img, (img.width - m) / 2, (img.height - m) / 2, m, m, 0, 0, s, s);
      cb(c.toDataURL('image/jpeg', 0.8));
    };
    img.onerror = () => {
      setFlash('bad', 'Could not read that image file.');
      render();
    };
    img.src = r.result;
  };
  r.readAsDataURL(file);
}

// ---------- black line icons ----------
const ICONS = {
  laptop: '<rect x="4" y="5" width="16" height="11" rx="1"/><path d="M2 19h20"/>',
  camera: '<path d="M4 8h3l2-2h6l2 2h3v11H4z"/><circle cx="12" cy="13" r="3.5"/>',
  projector: '<rect x="3" y="8" width="18" height="9" rx="2"/><circle cx="14" cy="12.5" r="2.5"/><path d="M6 17v2M18 17v2"/>',
  mic: '<rect x="9" y="3" width="6" height="11" rx="3"/><path d="M6 11a6 6 0 0 0 12 0M12 17v4M9 21h6"/>',
  tripod: '<path d="M12 4v8M12 12l-6 8M12 12l6 8M12 12v8M9 4h6"/>',
  speaker: '<rect x="6" y="3" width="12" height="18" rx="2"/><circle cx="12" cy="15" r="3"/><circle cx="12" cy="7.5" r="1"/>',
  book: '<path d="M5 4h11a3 3 0 0 1 3 3v13H8a3 3 0 0 1-3-3z"/><path d="M5 17a3 3 0 0 1 3-3h11"/>',
  calculator: '<rect x="5" y="3" width="14" height="18" rx="2"/><path d="M8 7h8M8 11h2M12 11h1M15 11h1M8 15h2M12 15h1M15 15h1"/>',
  box: '<path d="M4 8l8-4 8 4v9l-8 4-8-4z"/><path d="M4 8l8 4 8-4M12 12v9"/>',
  package: '<path d="m12 3 8.5 4.5v9L12 21l-8.5-4.5v-9L12 3Z"/><path d="m3.5 7.5 8.5 4.5 8.5-4.5M12 12v9"/><path d="m7.5 5.4 8.5 4.5"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 4-6 8-6s8 2 8 6"/>',
  cart: '<path d="M3 4h3l2.5 11h10l2-8H7"/><circle cx="10" cy="19" r="1.5"/><circle cx="17" cy="19" r="1.5"/>',
  search: '<circle cx="11" cy="11" r="6"/><path d="M20 20l-4.5-4.5"/>',
  clipboard: '<rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 4h6v3H9zM8.5 12l1.5 1.5 2.5-3M14 12h2.5M8.5 17l1.5 1.5 2.5-3M14 17h2.5"/>',
  idcard: '<rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="11" r="2"/><path d="M5.5 16c.5-2 5.5-2 7 0M14 10h4M14 14h4"/>',
  chat: '<path d="M4 5h16v11H9l-5 4z"/><path d="M8 9h8M8 12h5"/>',
  gear: '<path d="M12.22 2h-.44a2 2 0 0 0-1.99 1.7l-.17 1.28a8 8 0 0 0-1.43.83l-1.21-.5a2 2 0 0 0-2.48.91l-.22.38a2 2 0 0 0 .49 2.57l1.02.8a8 8 0 0 0 0 1.66l-1.02.8a2 2 0 0 0-.49 2.57l.22.38a2 2 0 0 0 2.48.91l1.21-.5c.44.34.92.62 1.43.83l.17 1.28a2 2 0 0 0 1.99 1.7h.44a2 2 0 0 0 1.99-1.7l.17-1.28c.51-.21.99-.49 1.43-.83l1.21.5a2 2 0 0 0 2.48-.91l.22-.38a2 2 0 0 0-.49-2.57l-1.02-.8a8 8 0 0 0 0-1.66l1.02-.8a2 2 0 0 0 .49-2.57l-.22-.38a2 2 0 0 0-2.48-.91l-1.21.5a8 8 0 0 0-1.43-.83l-.17-1.28A2 2 0 0 0 12.22 2z"/><circle cx="12" cy="12" r="3"/>',
  eye: '<path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6Z"/><circle cx="12" cy="12" r="3"/>',
  eyeOff: '<path d="M3 3l18 18M10.6 6.2A10.7 10.7 0 0 1 12 6c6.5 0 10 6 10 6a17 17 0 0 1-3.1 3.7M6.2 6.3C3.5 8.1 2 12 2 12s3.5 6 10 6c1 0 1.9-.2 2.7-.5"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/>'
};

const ic = (k, sz = 22) =>
  `<svg class="ic" viewBox="0 0 24 24" width="${sz}" height="${sz}" fill="none" stroke="#000" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[k] || ICONS.box}</svg>`;

const iconOf = i => {
  if (ICONS[i.emoji]) return i.emoji;
  const n = (i.name || '').toLowerCase();
  return [
    ['laptop', 'laptop'],
    ['camera', 'camera'],
    ['project', 'projector'],
    ['mic', 'mic'],
    ['tripod', 'tripod'],
    ['speaker', 'speaker'],
    ['book', 'book'],
    ['calc', 'calculator']
  ].find(([w]) => n.includes(w))?.[1] || 'box';
};

// ---------- activity log & status helpers ----------
const LAB = {
  Pending: 'SUBMITTED / PENDING',
  Approved: 'APPROVED',
  Borrowed: 'MARKED AS PICKED UP',
  Returned: 'RETURNED & CHECKED',
  Declined: 'DECLINED',
  Overdue: 'MARKED OVERDUE',
  Cancelled: 'CANCELLED BY STUDENT'
};

const stOf = r => (r.status === 'Borrowed' && r.due < today() ? 'Overdue' : r.status);

const passwordRequirements = password => ({
  length: password.length >= 8,
  uppercase: /[A-Z]/.test(password),
  number: /\d/.test(password),
  special: /[^A-Za-z0-9\s]/.test(password)
});

const isStrongPassword = password =>
  Object.values(passwordRequirements(password)).every(Boolean);

async function logReq(r, st) {
  const quantity = requestQuantity(r);
  const quantityLabel = quantity > 1 ? ` × ${quantity}` : '';
  await addLog(`Request #${r.no || '—'} — ${String(r.item || '').toUpperCase()}${quantityLabel} → STATUS: ${LAB[st] || st.toUpperCase()}`);
}

async function syncOverdue() {
  const overdueToMark = state.requests.filter(x => stOf(x) === 'Overdue' && !x.odLogged);
  if (!overdueToMark.length) return;
  for (const x of overdueToMark) {
    x.odLogged = true;
    try {
      if (state.usingSupabase) {
        await supabase.from('requests').update({ od_logged: true }).eq('id', x.id);
      }
      await logReq(x, 'Overdue');
    } catch {
      // ignore background overdue log failure
    }
  }
  if (!state.usingSupabase) saveLocalFallback();
}

// ---------- views ----------
function loginView() {
  const errorMessage = flash
    ? flashHTML()
    : state.dbWarning
    ? `<div class="msg bad" role="alert">${esc(state.dbWarning)}</div>`
    : '';
  return `<div class="card auth auth-login center">
    <h1 class="logo">Campus Borrow Hub</h1>
    <h2 class="auth-heading">WELCOME BACK!</h2>
    <form id="loginForm">
      <input id="lid" type="text" placeholder="School ID or Email" aria-label="School ID or Email" autocomplete="username" required>
      <div class="password-field">
        <input id="lpw" type="password" placeholder="Password" aria-label="Password" autocomplete="current-password" required>
        <button class="password-toggle" type="button" data-password-toggle="lpw" aria-label="Show password" aria-pressed="false">${ic('eye', 19)}</button>
      </div>
      <div class="auth-actions"><button class="link" type="button" data-go="forgot">Forgot password?</button></div>
      ${errorMessage}
      ${unconfirmedEmail ? `<p class="tag">Haven't received the confirmation email at <b>${esc(unconfirmedEmail)}</b>?</p><button class="link" type="button" data-act="resend-confirm" ${busy ? 'disabled' : ''}>${busy ? 'Sending...' : 'Resend verification email'}</button>` : ''}
      <button class="btn" type="submit" ${busy ? 'disabled' : ''}>${busy ? 'Logging in...' : 'Log in'}</button>
    </form>
    <p class="auth-footer">Don't have an account? <button class="link" type="button" data-go="signup">Sign up</button></p>
  </div>`;
}

function signupView() {
  return `<div class="card auth auth-signup center">
    <h1 class="logo">Campus Borrow Hub</h1>
    <h2 class="auth-heading">CREATE STUDENT ACCOUNT</h2>
    ${flashHTML()}
    <form id="signupForm" class="signup-form">
      <div class="signup-photo">
        <button class="avatar auth-avatar" id="avBtn" type="button" title="Add profile picture" aria-label="Add profile picture">${signupPhoto ? `<img src="${esc(safePhoto(signupPhoto))}" alt="">` : ic('camera', 26)}</button>
        <small class="tag">Profile picture (optional)</small>
      </div>
      <input type="file" id="photoIn" accept="image/*" hidden>
      <div class="signup-fields">
        <input id="sname" placeholder="Full Name" aria-label="Full Name" autocomplete="name" required>
        <input id="sid" placeholder="School ID Number" aria-label="School ID Number" required>
        <input id="smail" type="email" placeholder="Email" aria-label="Email" autocomplete="email" required>
        <input id="sbirth" type="text" placeholder="Birthdate (MM/DD/YYYY)" aria-label="Birthdate (MM/DD/YYYY)" autocomplete="bday" inputmode="numeric" pattern="(0[1-9]|1[0-2])/(0[1-9]|[12][0-9]|3[01])/[0-9]{4}" maxlength="10" title="Enter your birthdate as MM/DD/YYYY." required>
        <div class="password-field signup-password-field">
          <input id="spw" type="password" placeholder="Password" aria-label="Password" autocomplete="new-password" aria-describedby="passwordRules" required>
          <button class="password-toggle" type="button" data-password-toggle="spw" aria-label="Show password" aria-pressed="false">${ic('eye', 19)}</button>
          <p id="passwordRules" class="auth-password-popover">Password must include at least 8 characters, 1 uppercase letter, 1 number, and 1 special character.</p>
        </div>
        <label class="signup-confirm">
          <input id="spwConfirm" type="checkbox" required>
          <span>Confirm Password</span>
        </label>
      </div>
      <button class="btn" type="submit" ${busy ? 'disabled' : ''}>${busy ? 'Creating Account...' : 'Create Account'}</button>
    </form>
    <p class="auth-footer">Already registered? <button class="link" type="button" data-go="login">Log in</button></p>
  </div>`;
}

function forgotView() {
  return `<div class="card auth center">
    ${dbBannerHTML()}
    <h1 class="logo">Campus Borrow Hub</h1>
    <b style="font-size:1.3rem">RESET PASSWORD</b>
    <p class="tag">Enter your registered Gmail or School ID. We will send a password reset link to your Gmail.</p>
    ${flashHTML()}
    <form id="forgotForm">
      <input id="fid" placeholder="Registered Gmail or School ID" required>
      ${state.usingSupabase ? '' : `<input id="fpw" type="password" placeholder="New password (offline preview only, min. 6 chars)" required>
      <input id="fpw2" type="password" placeholder="Confirm new password" required>
      <div class="pw-row">
        <label><input type="checkbox" id="showForgotPw"> Show password</label>
        <span></span>
      </div>`}
      <button class="btn" type="submit" ${busy ? 'disabled' : ''}>${busy ? 'Sending...' : (state.usingSupabase ? 'Send Reset Email' : 'Change Password')}</button>
    </form>
    <p><button class="link" type="button" data-go="${esc(forgotFrom)}">Back to log in</button></p>
  </div>`;
}

function recoveryView() {
  return `<div class="card auth center">
    ${dbBannerHTML()}
    <h1 class="logo">Campus Borrow Hub</h1>
    <b style="font-size:1.3rem">SET NEW PASSWORD</b>
    <p class="tag">${recoveryEmail ? `Choose a new password for <b>${esc(recoveryEmail)}</b>.` : 'Enter your new password below.'}</p>
    ${flashHTML()}
    <form id="recoveryForm">
      <input id="rpw" type="password" placeholder="New password (min. 6 characters)" required>
      <input id="rpw2" type="password" placeholder="Confirm new password" required>
      <div class="pw-row">
        <label><input type="checkbox" id="showRecPw"> Show password</label>
        <span></span>
      </div>
      <button class="btn" type="submit" ${busy ? 'disabled' : ''}>${busy ? 'Saving...' : 'Update Password'}</button>
    </form>
    <p><button class="link" type="button" data-go="login">Back to log in</button></p>
  </div>`;
}

function navHTML() {
  const n = getCart().length;
  const src = safePhoto(me?.photo);
  return `<div class="card nav">
    <h1 class="logo" data-go="home">Campus Borrow Hub</h1>
    <div class="links">
      <a class="${view === 'home' ? 'on' : ''}" data-go="home">HOME</a>
      <a class="${view === 'pieces' ? 'on' : ''}" data-go="pieces">PIECES</a>
    </div>
    <div class="navr">
      <form class="search" id="searchForm">
        <input id="q" placeholder="Search equipment" value="${esc(query)}">
        <button type="submit" aria-label="Search">${ic('search')}</button>
      </form>
      <span class="cart" data-go="cart" title="My borrow list">${ic('cart')}${n ? `<b>${n}</b>` : ''}</span>
      <span class="nav-av" data-go="profile" title="My profile">${src ? `<img src="${esc(src)}" alt="">` : ic('user', 24)}</span>
    </div>
  </div>`;
}

function noticeHTML() {
  if (!me?.notice) return '';
  return `<div class="msg warn"><button class="btn sm" type="button" data-act="dismiss">Dismiss</button><b>Your password was changed</b> on ${esc(fmt(me.pwChanged))}. Your account is safe and fully accessible. If this wasn't you, please contact the admin.</div>`;
}

function homeView() {
  return navHTML() + `<div class="card home-card">${dbBannerHTML()}${noticeHTML()}${flashHTML()}
    <div class="hero">
      <div class="hero-content">
        <div class="ico">${['camera', 'laptop', 'projector', 'mic', 'book'].map(k => ic(k)).join('')}</div>
        <div class="hero-message">
          <h2>Borrow Smart, Learn Better</h2>
          <p>Get what you need, when you need it!</p>
        </div>
      </div>
      <button class="btn hero-cta" type="button" data-go="pieces">Browse equipment</button>
    </div>
  </div>`;
}

function piecesView() {
  const qLower = query.trim().toLowerCase();
  const list = items().filter(i => i.name.toLowerCase().includes(qLower));
  return navHTML() + `<div class="card pieces-card">${dbBannerHTML()}${noticeHTML()}${flashHTML()}
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
      <h3>Available Pieces ${query.trim() ? `<span class="tag">— results for "${esc(query.trim())}"</span>` : ''}</h3>
      ${query.trim() ? `<button class="btn sm" type="button" data-act="clear-search">Clear search</button>` : ''}
    </div>
    <div class="grid">${list.map(i => {
      return `<div class="item">
        <div>
          <div class="e">${ic(iconOf(i))}</div>
          <b>${esc(i.name)}</b>
          <div class="tag">${i.stock > 0 ? `${i.stock} available` : 'Out of stock'}</div>
        </div>
        <button class="btn sm" type="button" data-add="${i.id}">Add to list</button>
      </div>`;
    }).join('') || '<p>No equipment found matching your search.</p>'}</div>
  </div>`;
}

function cartView() {
  const cart = getCart();
  const itemMap = new Map(items().map(i => [i.id, i]));
  const validCartItems = cart.map(id => itemMap.get(id)).filter(Boolean);
  const hasUnavailable = validCartItems.some(i => i.stock < 1) || validCartItems.length !== cart.length;
  const min = today();
  const mine = reqs().filter(r => r.uid === me.id).slice().reverse();

  return navHTML() + `<div class="card">${dbBannerHTML()}${noticeHTML()}${flashHTML()}
    <h3>My Borrow List</h3>
    ${validCartItems.length ? `<div class="tablewrap"><table>
      ${validCartItems.map(i => `<tr>
        <td class="borrow-item">${ic(iconOf(i), 20)} <b>${esc(i.name)}</b> <span class="available">(${i.stock} available)</span></td>
        <td class="right"><button class="btn sm remove-item" type="button" data-rm="${i.id}">Remove</button></td>
      </tr>`).join('')}
    </table></div>
    ${hasUnavailable ? '<p class="tag" style="color:#9a2b2b">An item in your list is out of stock. Remove it before submitting.</p>' : ''}
    <label class="tag" for="due">Return date</label>
    <input type="date" id="due" min="${min}" value="${min}">
    <button class="btn" type="button" data-act="checkout" ${busy || hasUnavailable ? 'disabled' : ''}>${busy ? 'Submitting...' : 'Submit borrow request'}</button>`
    : '<p>Your list is empty. Add items from <button class="link" type="button" data-go="pieces">Pieces</button>.</p>'}
    <h3 style="margin-top:24px">My Requests</h3>
    <div class="tablewrap"><table>
      <tr><th>#</th><th>Item</th><th>Requested</th><th>Return by</th><th>Status</th><th>Action</th></tr>
      ${mine.map(r => {
        const st = stOf(r);
        const cKey = `cancelreq:${r.id}`;
        return `<tr>
          <td>${r.no || '—'}</td>
          <td>${esc(r.item)}</td>
          <td>${esc(fmt(r.at))}</td>
          <td>${esc(r.due)}</td>
          <td><span class="pill ${esc(st)}">${esc(st)}</span></td>
          <td>${st === 'Pending'
            ? (confirmKey === cKey
              ? `<span class="inline-confirm"><button class="btn sm red" type="button" data-cancelreq="${esc(r.id)}" ${busy ? 'disabled' : ''}>Confirm</button><button class="btn sm" type="button" data-act="unconfirm">Keep</button></span>`
              : `<button class="btn sm red" type="button" data-ask="${esc(cKey)}">Cancel</button>`)
            : '—'}</td>
        </tr>`;
      }).join('') || '<tr><td colspan="6">No requests yet.</td></tr>'}
    </table></div>
  </div>`;
}

function profileView() {
  const src = safePhoto(me?.photo);
  return navHTML() + `<div class="card center profile-card">${dbBannerHTML()}${noticeHTML()}${flashHTML()}
    <div class="avatar profile-avatar" id="avBtn2" style="border-style:solid">${src ? `<img src="${esc(src)}" alt="">` : ic('user', 24)}</div>
    <input type="file" id="photoIn2" accept="image/*" hidden>
    <small class="tag profile-caption">Tap the picture to change it</small>
    <h2 class="profile-name">${esc(me.name)}</h2>
    <p class="profile-details">School ID: ${esc(me.id)}<br>${esc(me.email)}</p>
    ${me.pwChanged ? `<p class="tag">Password last changed: ${esc(fmt(me.pwChanged))}</p>` : ''}
    <div class="subcard" id="userPwPanel" ${passwordPanelOpen ? '' : 'hidden'} style="max-width:440px;margin:12px auto 18px">
      <h3 style="margin-top:0">Update your password</h3>
      <form id="userPwForm">
        <input id="upw0" type="password" placeholder="Current password (optional)" autocomplete="current-password">
        <input id="upw1" type="password" placeholder="New password (min. 6 characters)" autocomplete="new-password" required>
        <input id="upw2" type="password" placeholder="Confirm new password" autocomplete="new-password" required>
        <button class="btn" type="submit" ${busy ? 'disabled' : ''}>${busy ? 'Updating...' : 'Update Password'}</button>
      </form>
    </div>
    <div class="profile-actions">
      <button class="btn password-panel-toggle" type="button" data-act="toggle-password-panel" aria-expanded="${passwordPanelOpen}" aria-controls="userPwPanel" aria-label="${passwordPanelOpen ? 'Close Change Password' : 'Change Password'}">
        <span class="password-toggle-full">${passwordPanelOpen ? 'Close Change Password' : 'Change Password'}</span>
        <span class="password-toggle-mobile">${passwordPanelOpen ? 'Close' : 'Change Password'}</span>
      </button>
      <button class="btn profile-logout" type="button" data-act="logout">Log out</button>
    </div>
  </div>`;
}

function adminView() {
  const us = users().filter(u => u.role !== 'admin');
  const rq = reqs();
  const it = items();
  const cfg = state.cfg;
  const cnt = s => rq.filter(r => stOf(r) === s).length;
  const low = it.filter(i => i.stock <= cfg.low);
  const od = cnt('Overdue');
  const T = (k, l) => `<button class="btn ${tab === k ? 'on' : ''}" type="button" data-tab="${k}">${l}</button>`;
  let body = '';

  if (tab === 'overview') {
    const logs = state.logs.slice(-6).reverse();
    const cards = [
      ['Pending', 'Pending Requests'],
      ['Approved', 'Approved'],
      ['Borrowed', 'Borrowed'],
      ['Overdue', 'Overdue']
    ];
    body = `<div class="adash">
      <div>
        <b class="fh">Request Status</b>
        <div class="sgrid">
          ${cards.map(([k, l]) => `<div class="box scard" data-filter="${k}" title="View ${l}"><h4>${l}</h4><span class="n">${cnt(k)}</span></div>`).join('')}
        </div>
      </div>
      <div class="side">
        <div class="box">
          <h4>Recent Activity</h4>
          <ul class="act">${logs.map(l => `<li>• [${esc(new Date(l.t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }))}] ${esc(l.text.replace(/[\u{1F300}-\u{1FAFF}\u2300-\u23FF\u2600-\u27BF\uFE0F]/gu, '').replace(/\s+/g, ' '))}</li>`).join('') || '<li>No activity yet.</li>'}</ul>
        </div>
        <div class="box">
          <h4>Quick Alerts</h4>
          <div class="alert"><span>Low Stock:</span><b>${low.length ? esc(low.map(i => `${i.name} (${i.stock})`).join(', ')) : 'All stocked'}</b></div>
          <div class="alert"><span>Overdue:</span><b>${od} Item${od === 1 ? '' : 's'}</b></div>
        </div>
      </div>
    </div>`;
  } else if (tab === 'requests') {
    const rqSearchLower = reqSearch.trim().toLowerCase();
    const list = rq
      .slice()
      .reverse()
      .filter(r => reqFilter === 'All' || stOf(r) === reqFilter)
      .filter(r =>
        !rqSearchLower ||
        String(r.no || '').includes(rqSearchLower) ||
        r.uname.toLowerCase().includes(rqSearchLower) ||
        r.uid.toLowerCase().includes(rqSearchLower) ||
        r.item.toLowerCase().includes(rqSearchLower)
      );
    body = `<div class="row" style="align-items:center;margin-bottom:8px">
        <select id="rf" style="max-width:220px">${['All', 'Pending', 'Approved', 'Borrowed', 'Overdue', 'Returned', 'Declined'].map(s => `<option ${s === reqFilter ? 'selected' : ''}>${s}</option>`).join('')}</select>
        <input id="rqSearchIn" placeholder="Filter by #, borrower, or item..." value="${esc(reqSearch)}" style="max-width:320px">
      </div>
      <div class="tablewrap"><table>
        <tr><th>#</th><th>Borrower</th><th>Item</th><th>Return by</th><th>Status</th><th>Action</th></tr>
        ${list.map(r => {
          const s = stOf(r);
          return `<tr>
            <td>${r.no || '—'}</td>
            <td>${esc(r.uname)} (${esc(r.uid)})</td>
            <td>${esc(r.item)}</td>
            <td>${esc(r.due)}</td>
            <td><span class="pill ${esc(s)}">${esc(s)}</span></td>
            <td>${
              s === 'Pending'
                ? `<button class="btn sm" type="button" data-st="${esc(r.id)}:Approved" ${busy ? 'disabled' : ''}>Approve</button><button class="btn sm red" type="button" data-st="${esc(r.id)}:Declined" ${busy ? 'disabled' : ''}>Decline</button>`
                : s === 'Approved'
                ? `<button class="btn sm" type="button" data-st="${esc(r.id)}:Borrowed" ${busy ? 'disabled' : ''}>Mark picked up</button><button class="btn sm red" type="button" data-st="${esc(r.id)}:Declined" ${busy ? 'disabled' : ''}>Cancel</button>`
                : (s === 'Borrowed' || s === 'Overdue')
                ? `<button class="btn sm" type="button" data-st="${esc(r.id)}:Returned" ${busy ? 'disabled' : ''}>Mark returned</button>`
                : '—'
            }</td>
          </tr>`;
        }).join('') || '<tr><td colspan="6">No requests match this filter.</td></tr>'}
      </table></div>`;
  } else if (tab === 'users') {
    body = `<div class="tablewrap"><table>
        <tr><th></th><th>Name</th><th>School ID</th><th>Registered Gmail</th><th>Active</th><th>Actions</th></tr>
        ${us.map(u => {
          const activeCount = rq.filter(r => r.uid === u.id && ['Approved', 'Borrowed', 'Overdue'].includes(stOf(r))).length;
          const dKey = `deluser:${u.id}`;
          return `<tr>
            <td>${avatar(u)}</td>
            <td>${esc(u.name)}</td>
            <td>${esc(u.id)}</td>
            <td>${esc(u.email)}</td>
            <td>${activeCount ? `<span class="badge">${activeCount}</span>` : '0'}</td>
            <td>
              <button class="btn sm" type="button" data-reset="${esc(u.id)}" ${busy ? 'disabled' : ''}>Reset password</button>
              ${confirmKey === dKey
                ? `<span class="inline-confirm"><button class="btn sm red" type="button" data-del="${esc(u.id)}" ${busy ? 'disabled' : ''}>Confirm delete</button><button class="btn sm" type="button" data-act="unconfirm">Cancel</button></span>`
                : `<button class="btn sm red" type="button" data-ask="${esc(dKey)}">Delete</button>`}
            </td>
          </tr>`;
        }).join('') || '<tr><td colspan="6">No registered students yet.</td></tr>'}
      </table></div>`;
  } else if (tab === 'items') {
    body = `<form id="itemForm" class="row">
        <input id="iname" placeholder="Equipment name" required>
        <select id="iicon">${['laptop', 'camera', 'projector', 'mic', 'tripod', 'speaker', 'book', 'calculator', 'box'].map(k => `<option value="${k}">${k}</option>`).join('')}</select>
        <input id="istock" type="number" min="0" placeholder="Stock" required>
        <button class="btn" style="margin:6px 0" type="submit" ${busy ? 'disabled' : ''}>Add</button>
      </form>
      <div class="tablewrap"><table>
        <tr><th>Item</th><th>Stock</th><th>Action</th></tr>
        ${it.map(i => {
          const dKey = `delitem:${i.id}`;
          return `<tr>
            <td>${ic(iconOf(i), 20)} ${esc(i.name)}</td>
            <td>
              <button class="btn sm" type="button" data-stock="${i.id}:-1" ${i.stock <= 0 || busy ? 'disabled' : ''}>−</button>
              <span style="display:inline-block;min-width:26px;text-align:center">${i.stock}</span>
              <button class="btn sm" type="button" data-stock="${i.id}:1" ${busy ? 'disabled' : ''}>+</button>
            </td>
            <td>${confirmKey === dKey
              ? `<span class="inline-confirm"><button class="btn sm red" type="button" data-delitem="${i.id}" ${busy ? 'disabled' : ''}>Confirm remove</button><button class="btn sm" type="button" data-act="unconfirm">Cancel</button></span>`
              : `<button class="btn sm red" type="button" data-ask="${esc(dKey)}">Remove</button>`}</td>
          </tr>`;
        }).join('') || '<tr><td colspan="3">No equipment in inventory.</td></tr>'}
      </table></div>`;
  } else {
    const clearKey = 'clearlog';
    body = `<h3>Low-stock alert</h3>
      <form id="cfgForm" class="row">
        <input id="lowIn" type="number" min="0" value="${cfg.low}" required>
        <button class="btn" style="margin:6px 0" type="submit" ${busy ? 'disabled' : ''}>Save</button>
      </form>
      <p class="tag">Equipment with this many or fewer left shows under Quick Alerts.</p>
      <h3>Change admin password</h3>
      <form id="adminPwForm" style="max-width:420px">
        <input id="apw0" type="password" placeholder="Current password" required>
        <input id="apw1" type="password" placeholder="New password (min. 6 characters)" required>
        <input id="apw2" type="password" placeholder="Confirm new password" required>
        <button class="btn" type="submit" ${busy ? 'disabled' : ''}>Update password</button>
      </form>
      <h3>Activity log</h3>
      ${confirmKey === clearKey
        ? `<span class="inline-confirm"><button class="btn sm red" type="button" data-act="clearlog" ${busy ? 'disabled' : ''}>Confirm clear log</button><button class="btn sm" type="button" data-act="unconfirm">Cancel</button></span>`
        : `<button class="btn red" type="button" style="max-width:240px" data-ask="${clearKey}">Clear activity log</button>`}`;
  }

  const bar = tab === 'overview'
    ? ''
    : `<div class="tabs">${T('overview', '← Dashboard')}${T('requests', 'Requests')}${T('users', 'Users')}${T('items', 'Inventory')}${T('settings', 'Settings')}</div>`;

  return `<div class="ahead">
      <h1 class="logo" data-tab="overview" style="cursor:pointer">Campus Borrow Hub</h1>
      <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">${avatar(me)}<span>${esc(me.name)}</span><h2>ADMIN PANEL</h2></div>
    </div>
    <div class="card">${dbBannerHTML()}${noticeHTML()}${flashHTML()}${bar}${body}
      <div class="admin-footer${tab === 'overview' ? '' : ' admin-footer-compact'}">
        ${tab === 'overview' ? `<nav class="admin-nav" aria-label="Admin sections">
          <button class="ibtn" type="button" data-tab="requests" title="Requests" aria-label="Requests">${ic('clipboard')}</button>
          <button class="ibtn" type="button" data-tab="users" title="Users" aria-label="Users">${ic('idcard')}</button>
          <button class="ibtn" type="button" data-tab="items" title="Inventory" aria-label="Inventory">${ic('package')}</button>
          <button class="ibtn" type="button" data-tab="settings" title="Settings" aria-label="Settings">${ic('gear')}</button>
        </nav>` : ''}
        <button class="btn sm admin-logout" type="button" data-act="logout">Log out</button>
      </div>
    </div>`;
}

function render() {
  const root = document.getElementById('app');
  if (!root) return;
  if (
    (view === 'admin' && me?.role !== 'admin') ||
    (['home', 'pieces', 'cart', 'profile'].includes(view) && me?.role !== 'student')
  ) {
    resolveRoute(true);
  }
  const isAuthView = ['login', 'signup'].includes(view);
  root.classList.toggle('auth-shell', isAuthView);
  document.body.classList.toggle('auth-screen', isAuthView);
  document.documentElement.classList.toggle('auth-document', isAuthView);
  if (!state.ready) {
    root.innerHTML = `<div class="card loading-box"><h1 class="logo">Campus Borrow Hub</h1><p class="tag" style="margin-top:12px">Connecting to Campus Borrow Hub...</p></div>`;
    return;
  }
  const v = {
    login: loginView,
    signup: signupView,
    forgot: forgotView,
    recovery: recoveryView,
    home: homeView,
    pieces: piecesView,
    cart: cartView,
    profile: profileView,
    admin: adminView
  }[view] || loginView;
  root.innerHTML = v();
  bind();
}

function bind() {
  const $ = id => document.getElementById(id);

  if (view === 'signup') {
    $('avBtn').onclick = () => $('photoIn').click();
    $('sbirth').addEventListener('input', event => {
      event.currentTarget.value = formatBirthDateInput(event.currentTarget.value);
    });
    $('photoIn').onchange = e =>
      readPhoto(e.target.files[0], d => {
        signupPhoto = d;
        $('avBtn').innerHTML = `<img src="${esc(d)}" alt="">`;
      });
  }

  if (view === 'forgot') {
    const toggle = $('showForgotPw');
    if (toggle) {
      toggle.onchange = e => {
        const f1 = $('fpw');
        const f2 = $('fpw2');
        if (f1 && f2) f1.type = f2.type = e.target.checked ? 'text' : 'password';
      };
    }
  }

  if (view === 'recovery') {
    const toggle = $('showRecPw');
    if (toggle) {
      toggle.onchange = e => {
        $('rpw').type = $('rpw2').type = e.target.checked ? 'text' : 'password';
      };
    }
  }

  if (view === 'profile') {
    $('avBtn2').onclick = () => $('photoIn2').click();
    $('photoIn2').onchange = e =>
      readPhoto(e.target.files[0], async d => {
        busy = true;
        render();
        try {
          if (state.usingSupabase) {
            const { error } = await supabase.from('users').update({ photo: d }).eq('id', me.id);
            if (error) throw error;
          }
          const u = state.users.find(x => x.id === me.id);
          if (u) u.photo = d;
          me.photo = d;
          if (!state.usingSupabase) saveLocalFallback();
          setFlash('ok', 'Profile picture updated.');
        } catch (err) {
          setFlash('bad', esc(formatSupabaseError(err)));
        } finally {
          busy = false;
          render();
        }
      });
  }

  if (view === 'admin' && tab === 'requests') {
    const rqIn = $('rqSearchIn');
    if (rqIn) {
      rqIn.oninput = e => {
        reqSearch = e.target.value;
        const pos = e.target.selectionStart;
        render();
        const next = document.getElementById('rqSearchIn');
        if (next) {
          next.focus();
          next.setSelectionRange(pos, pos);
        }
      };
    }
  }
}

// ---------- form submissions ----------
document.addEventListener('submit', async e => {
  e.preventDefault();
  if (busy) return;
  const f = e.target.id;
  const v = id => (document.getElementById(id)?.value || '').trim();

  if (f === 'loginForm') {
    busy = true;
    const identifier = v('lid');
    const identifierLower = identifier.toLowerCase();
    const registeredUser = users().find(
      user => String(user.id).toLowerCase() === identifierLower
    );
    const email = identifier.includes('@')
      ? identifierLower
      : registeredUser?.email?.toLowerCase();
    const password = document.getElementById('lpw')?.value || '';
    let attemptedAuthUser = null;
    render();
    try {
      if (!state.usingSupabase || !supabase) {
        throw new Error('Supabase is not configured. Add VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY to your environment.');
      }
      if (!email) {
        throw new Error('No account was found for that School ID. Try your registered email or contact an administrator.');
      }
      const { data, error } = await supabase.auth.signInWithPassword({ email, password });
      if (error) throw error;
      if (!data.user) throw new Error('Supabase did not return an authenticated user.');
      attemptedAuthUser = data.user;
      await setAuthenticatedUser(data.user);
      unconfirmedEmail = '';
      tab = 'overview';
      resolveRoute(true);
      await syncOverdue();
    } catch (err) {
      let message = err?.message || formatSupabaseError(err);
      if (err?.code === 'email_not_confirmed' || /email not confirmed/i.test(message)) {
        unconfirmedEmail = email;
        message = `Please confirm your email address (${email}) using the verification link we sent.`;
      }
      if (attemptedAuthUser && !me) {
        const { error: signOutError } = await supabase.auth.signOut();
        if (signOutError) {
          message += ` Signing out failed: ${formatSupabaseError(signOutError)}`;
        }
      }
      setFlash('bad', esc(message));
    } finally {
      busy = false;
      render();
    }
    return;
  }

  if (f === 'signupForm') {
    const name = v('sname');
    const mail = v('smail');
    const id = v('sid');
    const birthDateInput = v('sbirth');
    const birthDate = birthDateToISO(birthDateInput);
    const pw = document.getElementById('spw')?.value || '';
    const passwordConfirmed = document.getElementById('spwConfirm')?.checked || false;
    busy = true;
    render();
    const restoreFields = () => {
      Object.entries({ sname: name, smail: mail, sid: id, sbirth: birthDateInput, spw: pw }).forEach(([k, val]) => {
        const el = document.getElementById(k);
        if (el) el.value = val;
      });
      const confirmation = document.getElementById('spwConfirm');
      if (confirmation) confirmation.checked = passwordConfirmed;
    };

    try {
      if (!state.usingSupabase || !supabase) {
        throw new Error('Supabase is not configured. Student accounts can only be created through Supabase Auth.');
      }
      await refreshSilent();

      const err = !name
        ? 'Please enter your full name.'
        : !/^\S+@\S+\.\S+$/.test(mail)
        ? 'Please enter a valid email address.'
        : !id
        ? 'Please enter your ID number.'
        : !birthDate
        ? 'Enter a valid birthdate in MM/DD/YYYY format. It cannot be a future date.'
        : users().some(x => String(x.id).toLowerCase() === id.toLowerCase())
        ? 'That ID is already registered.'
        : users().some(x => x.email?.toLowerCase() === mail.toLowerCase())
        ? 'That email address is already registered.'
        : !isStrongPassword(pw)
        ? 'Use at least 8 characters, including an uppercase letter, a number, and a special character.'
        : !passwordConfirmed
        ? 'Please confirm your password.'
        : '';

      if (err) {
        setFlash('bad', err);
        busy = false;
        render();
        restoreFields();
        return;
      }

      let needsEmailConfirm = false;
      if (state.usingSupabase) {
        const { data: authData, error: authErr } = await supabase.auth.signUp({
          email: mail,
          password: pw,
          options: {
            emailRedirectTo: window.location.origin,
            data: { school_id: id, full_name: name, birth_date: birthDate, role: 'student' }
          }
        });
        if (authErr) throw authErr;
        needsEmailConfirm = !authData?.session;
      }

      const hashedPw = await hashSecret(pw);
      const newUser = {
        id,
        name,
        email: mail,
        birthDate,
        pw: hashedPw,
        role: 'user',
        photo: signupPhoto,
        pwChanged: null,
        notice: false
      };

      if (state.usingSupabase) {
        const { error } = await supabase.from('users').insert(mapUserToDb(newUser));
        if (error) throw error;
      }
      state.users.push(newUser);
      if (!state.usingSupabase) saveLocalFallback();
      await addLog(`Account Registered: ${name} (${id}) as STUDENT`);

      signupPhoto = '';
      unconfirmedEmail = needsEmailConfirm ? mail : '';
      setFlash(
        'ok',
        needsEmailConfirm
          ? `Account created! A verification email was sent to <b>${esc(mail)}</b>. Open the link in your inbox, then log in.`
          : 'Account created! You can now log in with your registered email or School ID.'
      );
      busy = false;
      go('login');
      return;
    } catch (err) {
      setFlash('bad', esc(formatSupabaseError(err)));
      busy = false;
      render();
      restoreFields();
      return;
    }
  }

  if (f === 'forgotForm') {
    const queryIdOrMail = v('fid');
    busy = true;
    render();
    try {
      await refreshSilent();
      const targetUser = state.users.find(
        x =>
          x.email.toLowerCase() === queryIdOrMail.toLowerCase() ||
          x.id.toLowerCase() === queryIdOrMail.toLowerCase()
      );
      const targetEmail =
        targetUser?.email ||
        (/^\S+@\S+\.\S+$/.test(queryIdOrMail) ? queryIdOrMail : '');

      if (!targetEmail) {
        setFlash('bad', 'No account found with that Gmail or School ID.');
        return;
      }

      if (state.usingSupabase) {
        const { error } = await supabase.auth.resetPasswordForEmail(targetEmail, {
          redirectTo: window.location.origin
        });
        if (error) throw error;
        await addLog(`Password Reset Requested: Sent reset email to ${targetEmail}`);
        setFlash(
          'ok',
          `Password reset email sent to <b>${esc(targetEmail)}</b>! Check your Gmail inbox and click the link to set a new password.`
        );
        busy = false;
        go(forgotFrom);
        return;
      }

      // Offline local preview fallback when Supabase keys are not configured
      const pw = document.getElementById('fpw')?.value || '';
      const pw2 = document.getElementById('fpw2')?.value || '';
      if (!targetUser) {
        setFlash('bad', 'No account found with that Gmail or School ID.');
        return;
      }
      const sameAsOld = await verifySecret(pw, targetUser.pw);
      const err = pw.length < 6
        ? 'Password must be at least 6 characters.'
        : pw !== pw2
        ? 'Passwords do not match.'
        : sameAsOld
        ? 'New password must be different from the old one.'
        : '';
      if (err) {
        setFlash('bad', err);
        return;
      }
      const hashedPw = await hashSecret(pw);
      const now = Date.now();
      targetUser.pw = hashedPw;
      targetUser.pwChanged = now;
      targetUser.notice = true;
      saveLocalFallback();
      setFlash(
        'ok',
        `Password changed for <b>${esc(targetUser.id)}</b> in local preview mode. Configure Supabase keys to send real Gmail reset emails.`
      );
      busy = false;
      go(forgotFrom);
      return;
    } catch (err) {
      setFlash('bad', esc(formatSupabaseError(err)));
    } finally {
      busy = false;
      render();
    }
    return;
  }

  if (f === 'recoveryForm') {
    const pw = document.getElementById('rpw')?.value || '';
    const pw2 = document.getElementById('rpw2')?.value || '';
    const err = pw.length < 6
      ? 'Password must be at least 6 characters.'
      : pw !== pw2
      ? 'Passwords do not match.'
      : '';
    if (err) {
      setFlash('bad', err);
      render();
      return;
    }
    busy = true;
    render();
    try {
      let email = recoveryEmail;
      if (state.usingSupabase) {
        const { data, error } = await supabase.auth.updateUser({ password: pw });
        if (error) throw error;
        email = email || data?.user?.email || '';
      }
      const hashedPw = await hashSecret(pw);
      const now = Date.now();
      const targetUser = state.users.find(
        x => email && x.email.toLowerCase() === email.toLowerCase()
      );
      if (targetUser) {
        if (state.usingSupabase) {
          await supabase
            .from('users')
            .update({ pw: hashedPw, pw_changed: now, notice: true })
            .eq('id', targetUser.id);
        }
        targetUser.pw = hashedPw;
        targetUser.pwChanged = now;
        targetUser.notice = true;
        if (!state.usingSupabase) saveLocalFallback();
      }
      if (state.usingSupabase) {
        await supabase.auth.signOut();
      }
      recoveryEmail = '';
      setFlash('ok', 'Your password has been updated! You can now log in with your Gmail and new password.');
      busy = false;
      go('login');
      return;
    } catch (err) {
      setFlash('bad', esc(formatSupabaseError(err)));
    } finally {
      busy = false;
      render();
    }
    return;
  }

  if (f === 'userPwForm' || f === 'adminPwForm') {
    const prefix = f === 'userPwForm' ? 'upw' : 'apw';
    const p0 = document.getElementById(`${prefix}0`)?.value || '';
    const p1 = document.getElementById(`${prefix}1`)?.value || '';
    const p2 = document.getElementById(`${prefix}2`)?.value || '';
    const restoreFields = () => {
      const current = document.getElementById(`${prefix}0`);
      const next = document.getElementById(`${prefix}1`);
      const confirm = document.getElementById(`${prefix}2`);
      if (current) current.value = p0;
      if (next) next.value = p1;
      if (confirm) confirm.value = p2;
    };
    const validationError = p1.length < 6
      ? 'New password must be at least 6 characters.'
      : p1 !== p2
      ? 'Passwords do not match.'
      : p0 && p1 === p0
      ? 'New password must be different.'
      : '';

    if (validationError) {
      setFlash('bad', validationError);
      render();
      restoreFields();
      return;
    }

    busy = true;
    render();
    let passwordUpdated = false;
    try {
      if (!state.usingSupabase || f === 'adminPwForm') {
        const okCurrent = p0 && await verifySecret(p0, me.pw);
        if (!okCurrent) throw new Error('Current password is incorrect.');
      }

      if (state.usingSupabase && f === 'userPwForm' && p0) {
        if (!supabase) throw new Error('Supabase is not configured.');
        const email = String(me?.email || '').trim();
        if (!email) throw new Error('The signed-in account does not have an email address.');
        const { data, error } = await supabase.auth.signInWithPassword({ email, password: p0 });
        if (error) throw error;
        if (!data.user) throw new Error('Supabase could not verify the current password.');
        if (data.user.email && data.user.email.toLowerCase() !== email.toLowerCase()) {
          throw new Error('The current password does not belong to this account.');
        }
      }

      const hashedPw = await hashSecret(p1);
      const now = Date.now();
      if (state.usingSupabase) {
        if (!supabase) throw new Error('Supabase is not configured.');
        const { error } = await supabase.auth.updateUser({ password: p1 });
        if (error) throw error;
        passwordUpdated = true;
      }
      const x = state.users.find(z => z.id === me.id);
      if (x) {
        x.pw = hashedPw;
        x.pwChanged = now;
      }
      me.pw = hashedPw;
      me.pwChanged = now;
      if (state.usingSupabase) {
        const { error } = await supabase
          .from('users')
          .update({ pw: hashedPw, pw_changed: now })
          .eq('id', me.id);
        if (error) throw error;
      } else {
        passwordUpdated = true;
        saveLocalFallback();
      }
      setFlash('ok', `Password updated successfully on ${esc(fmt(now))}.`);
    } catch (err) {
      const message = esc(formatSupabaseError(err));
      setFlash(
        passwordUpdated ? 'warn' : 'bad',
        passwordUpdated
          ? `Password was updated, but profile details could not be saved: ${message}`
          : message
      );
    } finally {
      busy = false;
      render();
      if (!passwordUpdated) restoreFields();
    }
    return;
  }

  if (f === 'searchForm') {
    query = v('q');
    go('pieces');
    return;
  }

  if (f === 'cfgForm') {
    const low = Math.max(0, Math.floor(Number(v('lowIn')) || 0));
    busy = true;
    render();
    try {
      state.cfg.low = low;
      await setConfigValue('low', low);
      setFlash('ok', 'Low-stock alert threshold saved.');
    } catch (err) {
      setFlash('bad', esc(formatSupabaseError(err)));
    } finally {
      busy = false;
      render();
    }
    return;
  }

  if (f === 'itemForm') {
    const name = v('iname');
    const emoji = v('iicon') || 'box';
    const stock = Math.max(0, Math.floor(Number(v('istock')) || 0));
    if (!name) {
      setFlash('bad', 'Please enter an equipment name.');
      render();
      return;
    }
    busy = true;
    render();
    try {
      const newItem = { id: Date.now(), name, emoji, stock };
      if (state.usingSupabase) {
        const { error } = await supabase.from('items').insert(newItem);
        if (error) throw error;
      }
      state.items.push(newItem);
      if (!state.usingSupabase) saveLocalFallback();
      await addLog(`System Update: Added ${stock} ${name.toUpperCase()} to inventory`);
      setFlash('ok', 'Equipment added.');
    } catch (err) {
      setFlash('bad', esc(formatSupabaseError(err)));
    } finally {
      busy = false;
      render();
    }
  }
});

// ---------- click handlers ----------
document.addEventListener('click', async e => {
  const passwordToggle = e.target.closest('[data-password-toggle]');
  if (passwordToggle) {
    if (busy) return;
    const input = document.getElementById(passwordToggle.dataset.passwordToggle);
    if (!input) return;
    const visible = input.type === 'password';
    input.type = visible ? 'text' : 'password';
    passwordToggle.innerHTML = ic(visible ? 'eyeOff' : 'eye', 19);
    passwordToggle.setAttribute('aria-label', visible ? 'Hide password' : 'Show password');
    passwordToggle.setAttribute('aria-pressed', String(visible));
    return;
  }

  const t = e.target.closest(
    '[data-go],[data-act],[data-add],[data-rm],[data-tab],[data-reset],[data-del],[data-stock],[data-delitem],[data-st],[data-filter],[data-role],[data-ask],[data-cancelreq]'
  );
  if (!t || busy) return;
  const d = t.dataset;

  if (d.act === 'toggle-password-panel') {
    passwordPanelOpen = !passwordPanelOpen;
    const panel = document.getElementById('userPwPanel');
    if (panel) panel.hidden = !passwordPanelOpen;
    t.setAttribute('aria-expanded', String(passwordPanelOpen));
    t.setAttribute('aria-label', passwordPanelOpen ? 'Close Change Password' : 'Change Password');
    const fullLabel = t.querySelector('.password-toggle-full');
    const mobileLabel = t.querySelector('.password-toggle-mobile');
    if (fullLabel) fullLabel.textContent = passwordPanelOpen ? 'Close Change Password' : 'Change Password';
    if (mobileLabel) mobileLabel.textContent = passwordPanelOpen ? 'Close' : 'Change Password';
    if (passwordPanelOpen) document.getElementById('upw0')?.focus();
    return;
  }

  if (d.ask) {
    confirmKey = d.ask;
    render();
    return;
  }

  if (d.act === 'unconfirm') {
    confirmKey = '';
    render();
    return;
  }

  if (d.act === 'resend-confirm' && unconfirmedEmail) {
    busy = true;
    render();
    try {
      const { error } = await supabase.auth.resend({
        type: 'signup',
        email: unconfirmedEmail,
        options: { emailRedirectTo: window.location.origin }
      });
      if (error) throw error;
      setFlash('ok', `Verification email resent to <b>${esc(unconfirmedEmail)}</b>. Please check your Gmail inbox.`);
    } catch (err) {
      setFlash('bad', esc(formatSupabaseError(err)));
    } finally {
      busy = false;
      render();
    }
    return;
  }

  if (d.act === 'dismiss-banner') {
    bannerDismissed = true;
    render();
    return;
  }

  if (d.act === 'clear-search') {
    query = '';
    render();
    return;
  }

  if (d.go) {
    if (d.go === 'forgot') forgotFrom = view;
    unconfirmedEmail = '';
    if (d.go === 'pieces' || d.go === 'cart' || d.go === 'home') {
      refreshSilent().then(() => {
        if (view === d.go) render();
      });
    }
    go(d.go);
    return;
  }

  if (d.filter) {
    reqFilter = d.filter;
    tab = 'requests';
    confirmKey = '';
    render();
    return;
  }

  if (d.tab) {
    tab = d.tab;
    confirmKey = '';
    render();
    refreshSilent().then(() => render());
    return;
  }

  if (d.act === 'logout') {
    if (state.usingSupabase) {
      const { error } = await supabase.auth.signOut();
      if (error) {
        setFlash('bad', esc(formatSupabaseError(error)));
        render();
        return;
      }
    }
    ls.set('cbh_session', null);
    me = null;
    confirmKey = '';
    setFlash('ok', 'You have been logged out.');
    go('login');
    return;
  }

  if (d.act === 'clearlog') {
    busy = true;
    confirmKey = '';
    render();
    try {
      if (state.usingSupabase) {
        const { error } = await supabase.from('activity_logs').delete().gte('id', 0);
        if (error) throw error;
      }
      state.logs = [];
      if (!state.usingSupabase) saveLocalFallback();
      setFlash('ok', 'Activity log cleared.');
    } catch (err) {
      setFlash('bad', esc(formatSupabaseError(err)));
    } finally {
      busy = false;
      render();
    }
    return;
  }

  if (d.act === 'dismiss') {
    busy = true;
    render();
    try {
      if (state.usingSupabase) {
        const { error } = await supabase.from('users').update({ notice: false }).eq('id', me.id);
        if (error) throw error;
      }
      const u = state.users.find(x => x.id === me.id);
      if (u) u.notice = false;
      me.notice = false;
      if (!state.usingSupabase) saveLocalFallback();
    } catch (err) {
      setFlash('bad', esc(formatSupabaseError(err)));
    } finally {
      busy = false;
      render();
    }
    return;
  }

  if (d.add) {
    const c = getCart();
    const itemId = +d.add;
    const item = items().find(i => i.id === itemId);
    if (!item) {
      setFlash('bad', 'That equipment could not be found. Refresh the list and try again.');
    } else if (item.stock < 1) {
      setFlash('bad', `${esc(item.name)} is currently out of stock.`);
    } else if (c.includes(itemId)) {
      setFlash('ok', `${esc(item.name)} is already in your borrow list.`);
    } else {
      c.push(itemId);
      setCart(c);
      setFlash('ok', `${esc(item.name)} added to your borrow list.`);
    }
    render();
    return;
  }

  if (d.rm) {
    setCart(getCart().filter(i => i !== +d.rm));
    render();
    return;
  }

  if (d.act === 'checkout') {
    const due = document.getElementById('due')?.value || '';
    if (!due) {
      setFlash('bad', 'Please choose a return date.');
      render();
      return;
    }
    if (due < today()) {
      setFlash('bad', 'Return date cannot be in the past.');
      render();
      return;
    }
    busy = true;
    render();
    try {
      await refreshSilent();
      const cart = getCart();
      const chosen = cart.map(id => items().find(i => i.id === id)).filter(Boolean);
      if (!chosen.length) {
        setFlash('bad', 'Your borrow list is empty.');
        return;
      }
      if (chosen.length !== cart.length) {
        setFlash('bad', 'Some equipment in your borrow list is no longer available. Remove it and try again.');
        return;
      }
      const unavailable = chosen.find(item => item.stock < 1);
      if (unavailable) {
        setFlash(
          'bad',
          `${esc(unavailable.name)} is currently out of stock. Remove it to continue.`
        );
        return;
      }

      let seq = state.cfg.seq || 411;
      const newReqs = chosen.map((it, idx) => ({
        id: `${Date.now()}-${it.id}-${idx}`,
        no: ++seq,
        uid: me.id,
        uname: me.name,
        item: it.name,
        itemId: it.id,
        quantity: 1,
        due,
        at: Date.now(),
        status: 'Pending',
        stockReserved: false,
        odLogged: false
      }));

      if (state.usingSupabase) {
        const { error } = await supabase.from('requests').insert(newReqs.map(mapReqToDb));
        if (error) throw error;
        await setConfigValue('seq', seq);
      }
      state.cfg.seq = seq;
      state.requests.push(...newReqs);
      if (!state.usingSupabase) saveLocalFallback();

      for (const q of newReqs) {
        await logReq(q, 'Pending');
      }
      setCart([]);
      setFlash('ok', 'Request submitted! Wait for the admin to approve it.');
    } catch (err) {
      setFlash('bad', esc(formatSupabaseError(err)));
    } finally {
      busy = false;
      render();
    }
    return;
  }

  if (d.cancelreq) {
    const reqId = d.cancelreq;
    busy = true;
    confirmKey = '';
    render();
    try {
      const q = state.requests.find(r => r.id === reqId && r.uid === me.id);
      if (!q || stOf(q) !== 'Pending') {
        setFlash('bad', 'Only pending requests can be cancelled.');
        return;
      }
      if (state.usingSupabase) {
        const { error } = await supabase.from('requests').update({ status: 'Declined' }).eq('id', q.id);
        if (error) throw error;
      }
      q.status = 'Declined';
      if (!state.usingSupabase) saveLocalFallback();
      await logReq(q, 'Cancelled');
      setFlash('ok', `Request #${q.no} cancelled.`);
    } catch (err) {
      setFlash('bad', esc(formatSupabaseError(err)));
    } finally {
      busy = false;
      render();
    }
    return;
  }

  if (d.reset) {
    const targetId = d.reset;
    confirmKey = '';
    busy = true;
    render();
    try {
      let targetUser = state.users.find(u => u.id === targetId) || null;
      if (state.usingSupabase && supabase) {
        const { data: freshUser, error: userErr } = await supabase
          .from('users')
          .select('id, name, email')
          .eq('id', targetId)
          .maybeSingle();
        if (userErr) throw userErr;
        if (freshUser) {
          targetUser = { ...(targetUser || {}), ...freshUser };
        }
      }

      const targetEmail = (targetUser?.email || '').trim();
      if (!targetUser || !targetEmail) {
        setFlash('bad', 'No registered Gmail address found for this student.');
        return;
      }

      if (!state.usingSupabase || !supabase) {
        setFlash(
          'bad',
          'Supabase is not configured yet. Add your SUPABASE_URL and SUPABASE_ANON_KEY in supabaseClient.js to send password reset emails.'
        );
        return;
      }

      const { error } = await supabase.auth.resetPasswordForEmail(targetEmail, {
        redirectTo: window.location.origin
      });
      if (error) throw error;

      await addLog(`Admin Action: Sent password reset email to ${targetEmail} (${targetUser.id})`);
      setFlash('ok', `Password reset email requested for <b>${esc(targetEmail)}</b>.`);
    } catch (err) {
      setFlash('bad', `Could not send reset email: ${esc(formatSupabaseError(err))}`);
    } finally {
      busy = false;
      render();
    }
    return;
  }

  if (d.del) {
    const targetId = d.del;
    const hasActive = state.requests.some(
      r => r.uid === targetId && ['Approved', 'Borrowed', 'Overdue'].includes(stOf(r))
    );
    if (hasActive) {
      confirmKey = '';
      setFlash('bad', 'Cannot delete a student account with active borrowed or approved items.');
      render();
      return;
    }
    busy = true;
    confirmKey = '';
    render();
    try {
      if (state.usingSupabase) {
        const { error } = await supabase.from('users').delete().eq('id', targetId);
        if (error) throw error;
      }
      state.users = state.users.filter(u => u.id !== targetId);
      state.requests = state.requests.filter(r => r.uid !== targetId);
      if (!state.usingSupabase) saveLocalFallback();
      await addLog(`Admin Action: Deleted student account ${targetId}`);
      setFlash('ok', 'Account deleted.');
    } catch (err) {
      setFlash('bad', esc(formatSupabaseError(err)));
    } finally {
      busy = false;
      render();
    }
    return;
  }

  if (d.stock) {
    const [idStr, deltaStr] = d.stock.split(':');
    const id = +idStr;
    const delta = +deltaStr;
    const x = state.items.find(i => i.id === id);
    if (!x) return;
    const nextStock = Math.max(0, x.stock + delta);
    if (nextStock === x.stock) return;

    busy = true;
    render();
    try {
      if (state.usingSupabase) {
        const { error } = await supabase.from('items').update({ stock: nextStock }).eq('id', id);
        if (error) throw error;
      }
      x.stock = nextStock;
      if (!state.usingSupabase) saveLocalFallback();
      if (delta > 0) {
        await addLog(`System Update: Added ${delta} ${x.name.toUpperCase()} to inventory`);
      }
    } catch (err) {
      setFlash('bad', esc(formatSupabaseError(err)));
    } finally {
      busy = false;
      render();
    }
    return;
  }

  if (d.delitem) {
    const itemId = +d.delitem;
    const hasActive = state.requests.some(
      r => r.itemId === itemId && ['Pending', 'Approved', 'Borrowed', 'Overdue'].includes(stOf(r))
    );
    if (hasActive) {
      confirmKey = '';
      setFlash('bad', 'Cannot remove equipment while it has active or pending borrow requests.');
      render();
      return;
    }
    busy = true;
    confirmKey = '';
    render();
    try {
      const target = state.items.find(i => i.id === itemId);
      if (state.usingSupabase) {
        const { error } = await supabase.from('items').delete().eq('id', itemId);
        if (error) throw error;
      }
      state.items = state.items.filter(i => i.id !== itemId);
      if (!state.usingSupabase) saveLocalFallback();
      if (target) {
        await addLog(`System Update: Removed ${target.name.toUpperCase()} from inventory`);
      }
      setFlash('ok', 'Equipment removed.');
    } catch (err) {
      setFlash('bad', esc(formatSupabaseError(err)));
    } finally {
      busy = false;
      render();
    }
    return;
  }

  if (d.st) {
    const [id, st] = d.st.split(':');
    busy = true;
    render();
    try {
      await refreshSilent();
      const q = state.requests.find(x => x.id === id);
      if (!q) {
        setFlash('bad', 'Request not found.');
        return;
      }
      const it = state.items.find(i => i.id === q.itemId);
      const prev = stOf(q);
      const quantity = requestQuantity(q);

      if (st === 'Approved') {
        if (!it || it.stock < quantity) {
          setFlash('bad', `Not enough stock to approve this request. ${quantity} requested; ${it?.stock ?? 0} available.`);
          return;
        }
        it.stock -= quantity;
        q.stockReserved = true;
      } else if (st === 'Declined' && (q.stockReserved || prev === 'Approved')) {
        if (it) it.stock += quantity;
        q.stockReserved = false;
      } else if (st === 'Returned' && (q.stockReserved || prev === 'Borrowed' || prev === 'Overdue')) {
        if (it) it.stock += quantity;
        q.stockReserved = false;
      }

      q.status = st;

      if (state.usingSupabase) {
        if (it) {
          const { error: itemErr } = await supabase
            .from('items')
            .update({ stock: it.stock })
            .eq('id', it.id);
          if (itemErr) throw itemErr;
        }
        const { error: reqErr } = await supabase
          .from('requests')
          .update({ status: q.status, stock_reserved: q.stockReserved })
          .eq('id', q.id);
        if (reqErr) throw reqErr;
      } else {
        saveLocalFallback();
      }

      await logReq(q, st);
      setFlash('ok', `Request #${q.no || '—'} marked as ${esc(st)}.`);
    } catch (err) {
      setFlash('bad', esc(formatSupabaseError(err)));
    } finally {
      busy = false;
      render();
    }
  }
});

document.addEventListener('change', e => {
  if (e.target.id === 'rf') {
    reqFilter = e.target.value;
    render();
  }
});

window.addEventListener('popstate', () => {
  resolveRoute(true);
  render();
});

// ---------- boot ----------
render();
initData();
