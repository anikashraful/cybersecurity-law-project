/**
 * CyberShield — script.js
 * All frontend JS: API calls, auth helpers, toast, utilities
 */

/* ── Auth Helpers ── */

function getCurrentUser() {
  try {
    return JSON.parse(localStorage.getItem('user') || 'null');
  } catch { return null; }
}

function authHeaders() {
  const user = getCurrentUser();
  return user?.token ? { 'Authorization': `Bearer ${user.token}` } : {};
}

function requireAuth() {
  if (!getCurrentUser()) {
    window.location.href = 'login.html';
  }
}

function logout() {
  fetch('/api/auth/logout', { method: 'POST', headers: authHeaders() })
    .catch(() => {})
    .finally(() => {
      localStorage.removeItem('user');
      window.location.href = 'login.html';
    });
}

/* ── Toast Notifications ── */

function showToast(message, type = 'info') {
  const container = document.getElementById('toast-container');
  if (!container) return;

  const icons = { success: '✅', error: '❌', info: 'ℹ️', warning: '⚠️' };
  const toast = document.createElement('div');
  toast.className = `toast toast--${type === 'error' ? 'error' : type === 'success' ? 'success' : 'info'}`;
  toast.innerHTML = `<span>${icons[type] || 'ℹ️'}</span><span>${message}</span>`;
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 3200);
}

/* ── API Wrappers ── */

const API = {
  async get(path) {
    const res = await fetch(path, { headers: { ...authHeaders() } });
    return res.json();
  },
  async post(path, body) {
    const res = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...authHeaders() },
      body: JSON.stringify(body)
    });
    return res.json();
  }
};

/* ── Form Utilities ── */

function collectFormData(formId) {
  const form = document.getElementById(formId);
  if (!form) return {};
  const data = {};
  form.querySelectorAll('[name]').forEach(el => {
    if (el.type === 'checkbox') {
      if (!data[el.name]) data[el.name] = [];
      if (el.checked) data[el.name].push(el.value);
    } else if (el.type === 'radio') {
      if (el.checked) data[el.name] = el.value;
    } else {
      data[el.name] = el.value;
    }
  });
  return data;
}

function setFormErrors(errors) {
  // errors: { fieldId: 'Error message' }
  Object.entries(errors).forEach(([id, msg]) => {
    const el = document.getElementById(id);
    if (!el) return;
    const group = el.closest('.form-group');
    if (group) {
      group.classList.add('has-error');
      const errDiv = group.querySelector('.form-error');
      if (errDiv) errDiv.textContent = msg;
    }
  });
}

function clearFormErrors() {
  document.querySelectorAll('.form-group.has-error').forEach(g => {
    g.classList.remove('has-error');
  });
}

/* ── Score Ring Animation ── */

function animateScoreRing(ringEl, score, color) {
  const circle = ringEl.querySelector('.score-ring__fill');
  const r = parseFloat(circle.getAttribute('r') || 54);
  const circum = 2 * Math.PI * r;
  circle.style.strokeDasharray = circum;
  circle.style.strokeDashoffset = circum; // start at 0%
  circle.style.stroke = color;
  // Trigger animation
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      circle.style.strokeDashoffset = circum - (score / 100) * circum;
    });
  });
}

/* ── Date Utilities ── */

function formatDate(dateStr) {
  if (!dateStr) return '—';
  return new Date(dateStr).toLocaleDateString('en-US', {
    year: 'numeric', month: 'short', day: 'numeric'
  });
}

function daysSince(dateStr) {
  const diff = Date.now() - new Date(dateStr).getTime();
  return Math.floor(diff / (1000 * 60 * 60 * 24));
}

/* ── Animate on scroll ── */

function initScrollAnimations() {
  const observer = new IntersectionObserver(entries => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        entry.target.style.opacity = '1';
        entry.target.style.transform = 'translateY(0)';
        observer.unobserve(entry.target);
      }
    });
  }, { threshold: 0.1, rootMargin: '0px 0px -40px 0px' });

  document.querySelectorAll('.feature-card, .stat-card').forEach(el => {
    el.style.opacity = '0';
    el.style.transform = 'translateY(20px)';
    el.style.transition = 'opacity 0.5s ease, transform 0.5s ease';
    observer.observe(el);
  });
}

/* ── Active nav link highlighting ── */

function highlightActiveNav() {
  const path = window.location.pathname.split('/').pop();
  document.querySelectorAll('.navbar__links a').forEach(a => {
    const href = a.getAttribute('href');
    if (href === path) a.classList.add('active');
  });
}

/* ── Init on DOM ready ── */

document.addEventListener('DOMContentLoaded', () => {
  initScrollAnimations();
  highlightActiveNav();
});
