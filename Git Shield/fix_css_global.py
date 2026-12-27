#!/usr/bin/env python3
from pathlib import Path

BASE = Path(r"C:\Users\bhabe\Documents\PROJECTS\Git Shield")

CSS_FIXES = """
/* ============================================================================
   GLOBAL LAYOUT FIXES - Scroll, Font Size, Text Case
   ============================================================================ */

/* Ensure scroll works on main content and sidebar */
.main {
  overflow-y: auto !important;
  max-height: none !important;
  height: auto !important;
}
.shell-body {
  overflow: hidden !important;
}
.rail {
  overflow-y: auto !important;
  height: 100vh !important;
}
.section {
  overflow: visible !important;
}

/* Small consistent font size across all dashboards */
body {
  font-size: 12px !important;
}
.rail-label, .nav-item, .nav-category, .nav-sub-link {
  font-size: 12px !important;
}
.topbar h1 { font-size: 18px !important; }
.section-head h2 { font-size: 16px !important; }
.card-title { font-size: 13px !important; }
.btn { font-size: 11px !important; }
.stat-value { font-size: 20px !important; }
.stat-label { font-size: 9px !important; }
.hint, .muted, .sub { font-size: 10.5px !important; }
.rail-group-label { font-size: 9px !important; }
.rail-sub-heading { font-size: 8.5px !important; }
.card-desc, .meta, .meta span { font-size: 10px !important; }
td, th { font-size: 11px !important; }

/* First letter caps only - no all-caps */
.rail-label,
.nav-item,
.nav-category,
.nav-sub-link,
.rail-group-label,
.rail-sub-heading,
.stat-label,
.section-index,
.btn,
.card-title,
.topbar h1,
.section-head h2 {
  text-transform: none !important;
}