import urllib.request

resp = urllib.request.urlopen('http://localhost:8080/')
html = resp.read().decode('utf-8')

checks = [
    ('hp-wrap', 'class="hp-wrap"' in html),
    ('hp-top', 'class="hp-top"' in html),
    ('hp-brand', 'class="hp-brand"' in html),
    ('hp-nav', 'class="hp-nav"' in html),
    ('hp-hero', 'class="hp-hero"' in html),
    ('hp-hero-content', 'class="hp-hero-content"' in html),
    ('hp-card', 'class="hp-card"' in html),
    ('hp-eyebrow', 'class="hp-eyebrow"' in html),
    ('hp-actions', 'class="hp-actions"' in html),
    ('hp-btn-primary', 'class="hp-btn hp-btn-primary"' in html),
    ('hp-btn-secondary', 'class="hp-btn hp-btn-secondary"' in html),
    ('hp-stats', 'class="hp-stats"' in html),
    ('hp-stat', 'class="hp-stat"' in html),
    ('hp-threat-ticker', 'class="hp-threat-ticker"' in html),
    ('ticker-track', 'class="ticker-track"' in html),
    ('ticker-content', 'class="ticker-content"' in html),
    ('hp-section', 'class="hp-section"' in html),
    ('hp-section-head', 'class="hp-section-head"' in html),
    ('hp-grid', 'class="hp-grid"' in html),
    ('hp-feature-card', 'class="hp-feature-card"' in html),
    ('hp-feature-icon', 'class="hp-feature-icon"' in html),
    ('hp-feature-title', 'class="hp-feature-title"' in html),
    ('hp-feature-desc', 'class="hp-feature-desc"' in html),
    ('hp-footer', 'class="hp-footer"' in html),
    ('animate-slide-in-left', 'animate-slide-in-left' in html),
    ('stagger-1', 'stagger-1' in html),
]

print('HTML Structure Checks:')
for name, result in checks:
    status = 'OK' if result else 'MISSING'
    print(status + ' ' + name)