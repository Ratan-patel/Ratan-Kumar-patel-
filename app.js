(() => {
  'use strict';

  const yearEl = document.getElementById('yr');
  if (yearEl) {
    yearEl.textContent = String(new Date().getFullYear());
  }

  const prefersReducedMotion =
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  const navbar = document.getElementById('navbar');
  if (navbar) {
    const syncNavbarScroll = () => {
      navbar.classList.toggle('scrolled', window.scrollY > 60);
    };
    syncNavbarScroll();
    window.addEventListener('scroll', syncNavbarScroll, { passive: true });
  }

  const hamburger = document.getElementById('hamburger');
  const navLinks = document.getElementById('primary-nav');

  const setMenuOpen = (open) => {
    if (!hamburger || !navLinks) return;
    navLinks.classList.toggle('open', open);
    hamburger.setAttribute('aria-expanded', String(open));
  };

  if (hamburger && navLinks) {
    hamburger.addEventListener('click', () => {
      const nextOpen = !navLinks.classList.contains('open');
      setMenuOpen(nextOpen);
    });

    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && navLinks.classList.contains('open')) {
        setMenuOpen(false);
        hamburger.focus();
      }
    });

    document.addEventListener('click', (event) => {
      if (!navLinks.classList.contains('open')) return;
      const target = event.target;
      if (navbar && target instanceof Node && !navbar.contains(target)) {
        setMenuOpen(false);
      }
    });
  }

  document.querySelectorAll('a[href^="#"]').forEach((anchor) => {
    anchor.addEventListener('click', (event) => {
      const href = anchor.getAttribute('href');
      if (!href || href === '#') return;
      const target = document.getElementById(href.slice(1));
      if (target) {
        event.preventDefault();
        target.scrollIntoView({
          behavior: prefersReducedMotion ? 'auto' : 'smooth',
        });
        if (href === '#main-content') {
          target.focus({ preventScroll: true });
        }
      }
      setMenuOpen(false);
    });
  });

  const contactForm = document.getElementById('contact-form');
  const formMsg = document.getElementById('form-msg');
  if (contactForm) {
    contactForm.addEventListener('submit', (event) => {
      event.preventDefault();
      if (!contactForm.reportValidity()) return;

      const data = new FormData(contactForm);
      const name = String(data.get('name') || '').trim();
      const email = String(data.get('email') || '').trim();
      const subject =
        String(data.get('subject') || '').trim() || 'Training / Security Inquiry';
      const body = String(data.get('message') || '').trim();

      if (formMsg) {
        formMsg.textContent = 'Opening mail client for patelratan460@gmail.com...';
      }

      const mailto =
        `mailto:patelratan460@gmail.com?subject=${encodeURIComponent(subject)}` +
        `&body=${encodeURIComponent(`From: ${name} (${email})\n\n${body}`)}`;
      window.location.href = mailto;
      contactForm.reset();
    });
  }

  const skillBars = document.querySelectorAll('.skill-bar');
  if (!prefersReducedMotion && 'IntersectionObserver' in window && skillBars.length > 0) {
    const observer = new IntersectionObserver(
      (entries, obs) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          const bar = entry.target;
          window.requestAnimationFrame(() => {
            window.requestAnimationFrame(() => {
              bar.classList.remove('animate-ready');
            });
          });
          obs.unobserve(bar);
        });
      },
      { threshold: 0.2 },
    );

    skillBars.forEach((bar) => {
      bar.classList.add('animate-ready');
      observer.observe(bar);
    });
  }
})();
