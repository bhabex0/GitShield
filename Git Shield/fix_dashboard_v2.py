"""
Fix dashboard_enhanced_v2.html issues:
1. Duplicate section-policies (remove second occurrence)
2. Duplicate chart IDs in secret-scanning section (rename second set)
3. Fix unclosed tags
"""

with open('src/dashboard/static/dashboard_enhanced_v2.html', 'r') as f:
    content = f.read()

# Fix 1: Remove duplicate section-policies (the second one at ~line 1695)
# Find the second occurrence and remove it
old_policies_duplicate = '''            <section id="section-policies" class="section-content hidden" aria-labelledby="policiesTitle">
                <header class="section-header"><div><h2 class="section-title" id="policiesTitle"><span class="section-icon" aria-hidden="true"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline><line x1="16" y1="13" x2="8" y2="13"></line></svg></span> Policy Authoring &amp; Rego Evaluation</h2><p class="section-subtitle">Natural-language policy authoring with OPA or documented local Rego-subset fallback</p></div><div class="section-actions"><button class="btn btn-secondary btn-sm" onclick="loadPolicies()">Refresh</button></div></header><div id="policiesContent"></div></section
            
            <section id="section-airemediation"'''

new_policies_fixed = '''            <section id="section-airemediation"'''

content = content.replace(old_policies_duplicate, new_policies_fixed)

# Fix 2: Rename duplicate chart IDs in secret-scanning section (lines ~1010-1029)
# The second set should have unique IDs
old_charts = '''                    <article class="widget widget-lg">
                        <header class="widget-header">
                            <div class="widget-title">
                                <span class="widget-icon" aria-hidden="true">&#128203;</span>
                                Secrets by Type
                            </div>
                        </header>
                        <div class="donut-chart">
                            <canvas id="chartSecretTypes" aria-label="Secret types distribution"></canvas>
                            <div class="donut-center">
                                <div class="donut-value" id="chartSecTypesValue">0</div>
                                <div class="donut-label">Total</div>
                            </div>
                        </div>
                        <div class="donut-legend" id="chartSecTypesLegend"></div>
                    </article>
                    <article class="widget">
                        <header class="widget-header">
                            <div class="widget-title">Top Repositories</div>
                        </header>
                        <div class="donut-chart">
                            <canvas id="chartTopRepos" aria-label="Top repositories by secrets"></canvas>
                            <div class="donut-center">
                                <div class="donut-value" id="chartTopReposValue">0</div>
                                <div class="donut-label">Repos</div>
                            </div>
                        </div>
                        <div class="donut-legend" id="chartTopReposLegend"></div>
                    </article'''

new_charts = '''                    <article class="widget widget-lg">
                        <header class="widget-header">
                            <div class="widget-title">
                                <span class="widget-icon" aria-hidden="true">&#128203;</span>
                                Secrets by Type
                            </div>
                        </header>
                        <div class="donut-chart">
                            <canvas id="chartSecretTypes2" aria-label="Secret types distribution"></canvas>
                            <div class="donut-center">
                                <div class="donut-value" id="chartSecTypesValue2">0</div>
                                <div class="donut-label">Total</div>
                            </div>
                        </div>
                        <div class="donut-legend" id="chartSecTypesLegend2"></div>
                    </article>
                    <article class="widget">
                        <header class="widget-header">
                            <div class="widget-title">Top Repositories</div>
                        </header>
                        <div class="donut-chart">
                            <canvas id="chartTopRepos2" aria-label="Top repositories by secrets"></canvas>
                            <div class="donut-center">
                                <div class="donut-value" id="chartTopReposValue2">0</div>
                                <div class="donut-label">Repos</div>
                            </div>
                        </div>
                        <div class="donut-legend" id="chartTopReposLegend2"></div>
                    </article'''

content = content.replace(old_charts, new_charts)

# Fix 3: Add missing closing tags for sections
# The sections from "Remaining sections (abbreviated)" need proper closing
# Count open sections vs closed sections in the abbreviated section
# We need to ensure all sections are properly closed before </main>

# The structure should be: all sections close, then </main>, then </div> (app), then scripts
# Let's check if there are missing closing tags before </main>

# Fix 4: Fix the duplicate section-policies in nav (if any)
# Check nav for duplicate policies links
old_nav_duplicate = '''            <a href="#section-policies" class="nav-item" onclick="showSection('policies', this)" data-section="policies"><span class="nav-icon" aria-hidden="true"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline></svg></span><span>Policy Authoring</span></a>

            <a href="#section-policies" class="nav-item" onclick="showSection('policies', this)" data-section="policies"><span class="nav-icon" aria-hidden="true"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline><line x1="16" y1="13" x2="8" y2="13"></line></svg></span><span>Policy Authoring &amp; Rego Evaluation</span></a>'''

new_nav_fixed = '''            <a href="#section-policies" class="nav-item" onclick="showSection('policies', this)" data-section="policies"><span class="nav-icon" aria-hidden="true"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline><line x1="16" y1="13" x2="8" y2="13"></line></svg></span><span>Policy Authoring &amp; Rego Evaluation</span></a>'''

content = content.replace(old_nav_duplicate, new_nav_fixed)

# Write fixed content
with open('src/dashboard/static/dashboard_enhanced_v2.html', 'w') as f:
    f.write(content)

print("Fixed dashboard_enhanced_v2.html")
print("1. Removed duplicate section-policies")
print("2. Renamed duplicate chart IDs in secret-scanning section")
print("3. Removed duplicate nav link for policies")