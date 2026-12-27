#!/usr/bin/env python3
"""Rename GitShield to GitShield across all project files."""

import os
from pathlib import Path

# Files to skip (binary, venv, etc.)
SKIP_DIRS = {'.venv', '__pycache__', '.git', 'node_modules', '.pytest_cache'}
SKIP_EXTENSIONS = {'.pyc', '.pyd', '.so', '.dll', '.exe', '.zip', '.gz', '.tar', '.whl', '.pptx'}

# Replacements (ordered: longer/more specific first)
REPLACEMENTS = [
    # Project name
    ('GitShield', 'GitShield'),
    ('gitshield', 'gitshield'),
    ('gitshield', 'gitshield'),
    ('GitShield', 'GitShield'),
    ('gitshield', 'gitshield'),
    
    # URLs and paths
    ('github.com/gitshield', 'github.com/gitshield'),
    ('github.com/GitShield', 'github.com/GitShield'),
    
    # Config/template references
    ('GITSHIELD', 'GITSHIELD'),
    ('gitshield', 'gitshield'),
]

def should_skip(path: Path) -> bool:
    """Check if file should be skipped."""
    # Skip directories
    for part in path.parts:
        if part in SKIP_DIRS:
            return True
    # Skip binary files
    if path.suffix.lower() in SKIP_EXTENSIONS:
        return True
    # Skip images and media
    if path.suffix.lower() in {'.png', '.jpg', '.jpeg', '.gif', '.ico', '.svg', '.woff', '.woff2', '.ttf', '.eot'}:
        return True
    return False

def replace_in_file(filepath: Path) -> int:
    """Replace text in a single file. Returns number of replacements made."""
    try:
        content = filepath.read_text(encoding='utf-8', errors='ignore')
    except Exception:
        return 0
    
    original = content
    for old, new in REPLACEMENTS:
        content = content.replace(old, new)
    
    if content != original:
        filepath.write_text(content, encoding='utf-8')
        # Count replacements
        count = 0
        for old, new in REPLACEMENTS:
            count += original.count(old)
        return count
    return 0

def main():
    root = Path('.')
    total_files = 0
    total_replacements = 0
    
    for filepath in root.rglob('*'):
        if filepath.is_file() and not should_skip(filepath):
            count = replace_in_file(filepath)
            if count > 0:
                total_files += 1
                total_replacements += count
                print(f"  {filepath}: {count} replacements")
    
    print(f"\n{'='*50}")
    print(f"Files modified: {total_files}")
    print(f"Total replacements: {total_replacements}")
    print(f"{'='*50}")
    print("\n✅ Renaming complete!")
    print("\nNext steps:")
    print("1. Review changes with: git diff")
    print("2. Update any hardcoded references in scripts")
    print("3. Update Docker image names if applicable")
    print("4. Update Helm chart name if applicable")
    print("5. Regenerate PPTX: .venv\\Scripts\\python slides/generate_ppt.py")

if __name__ == '__main__':
    main()