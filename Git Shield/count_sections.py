import re

with open('src/dashboard/static/dashboard_enhanced_v2.html', 'r') as f:
    content = f.read()

# Count all section opens and closes
section_opens = len(re.findall(r'<section[^>]*>', content))
section_closes = len(re.findall(r'</section>', content))
print(f'section: {section_opens} open vs {section_closes} close (diff: {section_opens - section_closes})')

# Count div opens and closes
div_opens = len(re.findall(r'<div[^>]*>', content))
div_closes = len(re.findall(r'</div>', content))
print(f'div: {div_opens} open vs {div_closes} close (diff: {div_opens - div_closes})')

# Find all section tags with their line numbers
for i, match in enumerate(re.finditer(r'<section[^>]*>', content)):
    # Get line number
    line_num = content[:match.start()].count('\n') + 1
    tag = match.group()
    # Extract id if present
    id_match = re.search(r'id="([^"]*)"', tag)
    id_str = f' id="{id_match.group(1)}"' if id_match else ''
    print(f'  Line {line_num}: <section{id_str}>')

print()
print('--- Closing sections ---')
for i, match in enumerate(re.finditer(r'</section>', content)):
    line_num = content[:match.start()].count('\n') + 1
    print(f'  Line {line_num}: </section>')