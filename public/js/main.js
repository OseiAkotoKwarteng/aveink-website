// Small enhancements: mobile menu & smooth scrolling
    const toggle = document.getElementById('toggle');
    const header = document.querySelector('header');

    toggle?.addEventListener('click', () => {
      const menu = document.querySelector('.menu');
      if(!menu) return;
      const open = getComputedStyle(menu).display !== 'none';
      menu.style.display = open ? 'none' : 'flex';
    });

    // Smooth scroll for in-page links
    document.querySelectorAll('a[href^="#"]').forEach(a => {
      a.addEventListener('click', (e) => {
        const id = a.getAttribute('href');
        if(!id || id === '#') return;
        const el = document.querySelector(id);
        if(!el) return;
        e.preventDefault();
        window.scrollTo({ top: el.offsetTop - header.offsetHeight, behavior: 'smooth' });
      });
    });

    // Simple fading slideshow
  (function () {
    const slides = document.querySelectorAll('.hero-media .slide');
    if (!slides.length) return;
    let i = 0;
    setInterval(() => {
      slides[i].classList.remove('active');
      i = (i + 1) % slides.length;
      slides[i].classList.add('active');
    }, 4000); // change slide every 4 seconds
  })();

  (function () {
    const MODAL_KEY = 'aveink_nw_hide';
    const backdrop = document.getElementById('nw-modal');
    const closeBtn = document.getElementById('nw-close');
    //const form = document.getElementById('nw-form');
    const wa = document.getElementById('nw-wa');

    function openModal() {
      //if (localStorage.getItem(MODAL_KEY) === '1') return;
      backdrop?.classList.add('show');
      backdrop?.setAttribute('aria-hidden', 'false');
    }
    function closeModal(persist = false) {
      backdrop?.classList.remove('show');
      backdrop?.setAttribute('aria-hidden', 'true');
      //if (persist) localStorage.setItem(MODAL_KEY, '1'); // don't show again
    }

    // Show after 5s (first visit)
    setTimeout(openModal, 5000);

    // Close handlers
    closeBtn?.addEventListener('click', () => closeModal(true));
    backdrop?.addEventListener('click', (e) => {
      if (e.target === backdrop) closeModal(true);
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') closeModal(true);
    });

    // Subscribe handler
    //form?.addEventListener('submit', (e) => {
     // e.preventDefault();
     // const email = document.getElementById('nw-email')?.value.trim();
     // if (!email) return;
    //  alert('Thanks for subscribing, we\'ll keep you updated!');
    //  closeModal(true);
      // TODO: send email to your backend or a service like Mailchimp/ConvertKit
   // });

    // WhatsApp channel click: also persist hide
    wa?.addEventListener('click', () => closeModal(true));
  })();
  // Inquiry form submission
  (function () {
    const form = document.getElementById('inquiry-form');
    if (!form) return;

    const API_URL = 'http://localhost:3000/api/inquiries';

    form.addEventListener('submit', async (e) => {
      e.preventDefault();

      const payload = {
        full_name: document.getElementById('full_name').value.trim(),
        whatsapp: document.getElementById('whatsapp').value.trim(),
        service: document.getElementById('service').value,
        destination: document.getElementById('destination').value.trim(),
        user_agent: navigator.userAgent,
        page_url: location.href
      };

      try {
        const res = await fetch(API_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (data.ok) {
          alert('Thanks! We received your inquiry and will contact you shortly.');
          form.reset();
        } else {
          alert('Save failed. Please try again.');
          console.error(data);
        }
      } catch (err) {
        alert('Network error. Is the server running?');
        console.error(err);
      }
    });
  })();

  (function () {
    const form = document.getElementById('contact-form');
    if (!form) return;

    const API_BASE = location.origin;
const INQUIRIES_URL = `${API_BASE}/api/inquiries`;
const CONTACTS_URL  = `${API_BASE}/api/contacts`;


    form.addEventListener('submit', async (e) => {
      e.preventDefault();

      const payload = {
        full_name: document.getElementById('c_full_name').value.trim(),
        email: document.getElementById('c_email').value.trim(),
        whatsapp: document.getElementById('c_whatsapp').value.trim(),
        service: document.getElementById('c_service').value,
        goal: document.getElementById('c_goal').value.trim()
      };

      try {
        const res = await fetch(API_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (data.ok) {
          alert('Thanks! We received your message and will get back within 24 hours.');
          form.reset();
        } else {
          alert('Save failed. Please try again.');
          console.error(data);
        }
      } catch (err) {
        alert('Network error. Is the server running?');
        console.error(err);
      }
    });
  })();

    // Current year in footer
    document.getElementById('year').textContent = new Date().getFullYear();

    // Typewriter effect
    document.addEventListener('DOMContentLoaded', () => {
  const prefersReduced =
    window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function createTyper(el, phrases, opts = {}) {
    const TYPE = opts.type ?? 70;      // ms per typed char
    const ERASE = opts.erase ?? 50;    // ms per erased char
    const HOLD  = opts.hold  ?? 1200;  // pause at full phrase
    const GAP   = opts.gap   ?? 400;   // pause before next phrase

    if (prefersReduced) { el.textContent = phrases[0]; return; }

    let i = 0, j = 0, deleting = false;

    (function step() {
      const text = phrases[i];

      if (!deleting) {
        el.textContent = text.slice(0, j + 1);
        j++;
        if (j === text.length) { deleting = true; return setTimeout(step, HOLD); }
        return setTimeout(step, TYPE);
      } else {
        el.textContent = text.slice(0, j - 1);
        j--;
        if (j === 0) { deleting = false; i = (i + 1) % phrases.length; return setTimeout(step, GAP); }
        return setTimeout(step, ERASE);
      }
    })();
  }

  // Initialize THIS paragraph’s typer
  const el = document.getElementById('typer-services');
  if (el) {
    createTyper(el, [
      "Migration and Residency",
      "Study Abroad",
      "Work Abroad",
      "Visitor Visas",
      "Accommodation Guidance",
      "Airline Ticketing",
      "Visa Consulting"
    ]);
  }
});


(function(){
    const modal = document.getElementById('dupEmailModal');
    if (!modal) return;
    modal.querySelectorAll('[data-close]').forEach(btn => {
      btn.addEventListener('click', () => modal.classList.remove('show'));
    });
  })();
  
////

  (function () {
  const form = document.getElementById('nw-form');
  if (!form) return;

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const emailEl = document.getElementById('nw-email');
    const btn = form.querySelector('button[type="submit"]');
    const email = (emailEl?.value || '').trim();

    if (!email) return;

    btn.disabled = true;
    const originalText = btn.textContent;
    btn.textContent = 'Subscribing...';

    try {
      const r = await fetch('/api/subscribers', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email })
      });
      const data = await r.json();

      if (data.ok) {
        btn.textContent = data.duplicate ? 'Already subscribed ✓' : 'Subscribed ✓';
        // Optional: clear input
        // emailEl.value = '';
      } else {
        btn.textContent = originalText;
        alert(data.error || 'Could not subscribe');
      }
    } catch (err) {
      console.error(err);
      btn.textContent = originalText;
      alert('Network error');
    } finally {
      setTimeout(() => {
        btn.disabled = false;
        btn.textContent = originalText;
      }, 2000);
    }
  });
})();


