#!/usr/bin/env python3
"""Generate comparison PDF from markdown."""

from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_JUSTIFY
import re

def md_to_pdf(md_path, pdf_path):
    """Convert markdown to PDF."""
    
    with open(md_path, 'r', encoding='utf-8') as f:
        content = f.read()
    
    doc = SimpleDocTemplate(pdf_path, pagesize=A4,
                          leftMargin=0.7*inch, rightMargin=0.7*inch,
                          topMargin=0.7*inch, bottomMargin=0.7*inch,
                          title="GitShield vs Competitors - Comparison Analysis")
    
    styles = getSampleStyleSheet()
    
    # Custom styles
    title_style = ParagraphStyle('Title', parent=styles['Title'], fontSize=20, spaceAfter=12, textColor=colors.HexColor('#1a237e'))
    h1_style = ParagraphStyle('H1', parent=styles['Heading1'], fontSize=16, spaceBefore=16, spaceAfter=8, textColor=colors.HexColor('#1a237e'))
    h2_style = ParagraphStyle('H2', parent=styles['Heading2'], fontSize=14, spaceBefore=12, spaceAfter=6, textColor=colors.HexColor('#303f9f'))
    body_style = ParagraphStyle('Body', parent=styles['BodyText'], fontSize=9.5, spaceAfter=6, alignment=TA_JUSTIFY, leading=13)
    bullet_style = ParagraphStyle('Bullet', parent=styles['BodyText'], fontSize=9.5, spaceAfter=3, leftIndent=14, bulletIndent=4, leading=13)
    table_cell_style = ParagraphStyle('TableCell', parent=styles['BodyText'], fontSize=7.5, leading=9)
    table_cell_bold = ParagraphStyle('TableCellBold', parent=table_cell_style, fontName='Helvetica-Bold')
    table_header_style = ParagraphStyle('TableHeader', parent=table_cell_style, fontName='Helvetica-Bold', textColor=colors.white)
    
    story = []
    
    # Parse markdown lines
    lines = content.split('\n')
    table_data = []
    in_table = False
    
    for line in lines:
        line = line.rstrip()
        
        # Skip empty lines at start
        if not line and not story:
            continue
            
        # Title
        if line.startswith('# '):
            story.append(Paragraph(line[2:], title_style))
            story.append(Spacer(1, 12))
            continue
        
        # Headers
        if line.startswith('## '):
            story.append(Paragraph(line[3:], h1_style))
            story.append(Spacer(1, 6))
            continue
        
        if line.startswith('### '):
            story.append(Paragraph(line[4:], h2_style))
            story.append(Spacer(1, 4))
            continue
        
        # Horizontal rule
        if line.startswith('---'):
            story.append(HRFlowable(width='100%', thickness=1, color=colors.HexColor('#bdbdbd'), spaceBefore=6, spaceAfter=6))
            continue
        
        # Tables
        if line.startswith('|'):
            if not in_table:
                in_table = True
                table_data = []
            cells = [c.strip() for c in line.split('|') if c.strip()]
            if cells and not all(c.startswith('-') for c in cells):
                table_data.append(cells)
            continue
        else:
            if in_table and table_data:
                story.append(create_table(table_data, table_cell_style, table_header_style))
                table_data = []
                in_table = False
            story.append(Spacer(1, 6))
        
        # Bullet points
        if line.startswith('- ') or line.startswith('* '):
            text = line[2:]
            story.append(Paragraph(text, bullet_style, bulletText='•'))
            continue
        
        # Regular paragraphs
        if line and not line.startswith('|') and not line.startswith('#'):
            story.append(Paragraph(line, body_style))
    
    # Handle remaining table
    if in_table and table_data:
        story.append(create_table(table_data, table_cell_style, table_header_style))
    
    doc.build(story)
    print(f"PDF generated: {pdf_path}")


def create_table(data, table_cell_style, table_header_style):
    """Create a formatted table from markdown table data."""
    if not data or len(data) < 2:
        return Spacer(1, 10)
    
    # First row is header
    header = data[0]
    rows = data[1:]
    
    # Convert to paragraphs
    table_data = []
    
    # Header row
    header_row = [Paragraph(h, table_header_style) for h in header]
    table_data.append(header_row)
    
    # Data rows
    for row in rows:
        row_paras = [Paragraph(cell, table_cell_style) for cell in row]
        table_data.append(row_paras)
    
    # Calculate column widths (equal distribution)
    num_cols = len(header)
    col_width = 7.0 / num_cols  # 7 inches available
    
    table = Table(table_data, colWidths=[col_width*inch] * num_cols, repeatRows=1)
    
    # Style
    table_style = TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#303f9f')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('BACKGROUND', (0, 1), (-1, -1), colors.white),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#e8eaf6')]),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#90a4ae')),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('LEFTPADDING', (0, 0), (-1, -1), 4),
        ('RIGHTPADDING', (0, 0), (-1, -1), 4),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
    ])
    table.setStyle(table_style)
    
    return table


if __name__ == '__main__':
    md_to_pdf('docs/comparison_analysis.md', 'GitShield_vs_Competitors_Comparison.pdf')
    print("PDF generated successfully!")