from pathlib import Path
import fitz  # PyMuPDF

pdf_path = Path('C:/Users/bhabe/Documents/PROJECTS/Git Shield/github-leak-monitor/GitShield_vs_Competitors_Comparison (1).pdf')
doc = fitz.open(str(pdf_path))
for page in doc:
    text = page.get_text()
    if text:
        print(text)
