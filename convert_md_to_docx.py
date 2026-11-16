#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Python script to convert DLU_WAF_ENTERPRISE_SYSTEM_MANUAL.md to a professional Word document (.docx)
using only the Python standard library (zipfile, xml.sax.saxutils).
"""

import sys
import os
import re
import zipfile
from xml.sax.saxutils import escape

def escape_xml(text):
    return escape(text, entities={'"': '&quot;', "'": '&apos;'})

def build_docx(md_path, docx_path):
    with open(md_path, 'r', encoding='utf-8') as f:
        lines = f.readlines()

    body_xml_parts = []

    in_code_block = False
    code_block_lines = []
    
    in_table = False
    table_rows = []

    def flush_code_block():
        nonlocal code_block_lines
        if not code_block_lines:
            return
        code_text = "".join(code_block_lines).rstrip()
        code_block_lines = []
        for line in code_text.split('\n'):
            esc = escape_xml(line)
            p_xml = f"""<w:p>
  <w:pPr>
    <w:pBdr>
      <w:top w:val="single" w:sz="4" w:space="1" w:color="CBD5E1"/>
      <w:left w:val="single" w:sz="18" w:space="4" w:color="0284C7"/>
      <w:bottom w:val="single" w:sz="4" w:space="1" w:color="CBD5E1"/>
      <w:right w:val="single" w:sz="4" w:space="1" w:color="CBD5E1"/>
    </w:pBdr>
    <w:shd w:val="clear" w:color="auto" w:fill="F8FAFC"/>
    <w:spacing w:before="60" w:after="60" w:line="240" w:lineRule="auto"/>
    <w:ind w:left="240" w:right="240"/>
  </w:pPr>
  <w:r>
    <w:rPr>
      <w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas"/>
      <w:sz w:val="19"/>
      <w:color w:val="0F172A"/>
    </w:rPr>
    <w:t xml:space="preserve">{esc}</w:t>
  </w:r>
</w:p>"""
            body_xml_parts.append(p_xml)

    def flush_table():
        nonlocal table_rows
        if not table_rows:
            return
        # Render table
        tbl_xml = ['<w:tbl>',
                   '<w:tblPr>',
                   '<w:tblW w:w="5000" w:type="pct"/>',
                   '<w:tblBorders>',
                   '<w:top w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>',
                   '<w:left w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>',
                   '<w:bottom w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>',
                   '<w:right w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>',
                   '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>',
                   '<w:insideV w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>',
                   '</w:tblBorders>',
                   '<w:tblCellMar>',
                   '<w:top w:w="120" w:type="dxa"/>',
                   '<w:bottom w:w="120" w:type="dxa"/>',
                   '<w:left w:w="160" w:type="dxa"/>',
                   '<w:right w:w="160" w:type="dxa"/>',
                   '</w:tblCellMar>',
                   '</w:tblPr>']
        
        is_first = True
        for row in table_rows:
            tbl_xml.append('<w:tr>')
            for cell in row:
                shd = '<w:shd w:val="clear" w:color="auto" w:fill="F1F5F9"/>' if is_first else '<w:shd w:val="clear" w:color="auto" w:fill="FFFFFF"/>'
                bld = '<w:b/>' if is_first else ''
                txt = escape_xml(cell.strip())
                tbl_xml.append(f"""<w:tc>
  <w:tcPr>{shd}</w:tcPr>
  <w:p>
    <w:pPr><w:spacing w:before="60" w:after="60"/></w:pPr>
    <w:r>
      <w:rPr>
        <w:rFonts w:ascii="Arial" w:hAnsi="Arial"/>
        {bld}
        <w:sz w:val="21"/>
        <w:color w:val="0F172A"/>
      </w:rPr>
      <w:t xml:space="preserve">{txt}</w:t>
    </w:r>
  </w:p>
</w:tc>""")
            tbl_xml.append('</w:tr>')
            is_first = False
        tbl_xml.append('</w:tbl>')
        body_xml_parts.append("\n".join(tbl_xml))
        table_rows = []

    for raw_line in lines:
        line = raw_line.rstrip('\r\n')
        
        # Check for code block toggle
        if line.startswith('```'):
            if in_code_block:
                in_code_block = False
                flush_code_block()
            else:
                if in_table:
                    in_table = False
                    flush_table()
                in_code_block = True
            continue

        if in_code_block:
            code_block_lines.append(line)
            continue

        # Check for Markdown table row
        if line.strip().startswith('|') and line.strip().endswith('|'):
            # Check if delimiter row like |---|---|
            if re.match(r'^\s*\|(?:\s*:?-+:?\s*\|)+\s*$', line):
                continue
            cells = [c for c in line.strip().split('|')[1:-1]]
            if cells:
                in_table = True
                table_rows.append(cells)
                continue
        else:
            if in_table:
                in_table = False
                flush_table()

        # Blank line
        if not line.strip():
            continue

        # Horizontal rule
        if line.strip() in ['---', '***', '___']:
            p_xml = """<w:p>
  <w:pPr>
    <w:pBdr>
      <w:bottom w:val="single" w:sz="8" w:space="8" w:color="CBD5E1"/>
    </w:pBdr>
    <w:spacing w:before="120" w:after="160"/>
  </w:pPr>
</w:p>"""
            body_xml_parts.append(p_xml)
            continue

        # Headings
        if line.startswith('# '):
            text = escape_xml(line[2:].strip())
            p_xml = f"""<w:p>
  <w:pPr>
    <w:pStyle w:val="Heading1"/>
    <w:spacing w:before="360" w:after="160"/>
  </w:pPr>
  <w:r>
    <w:rPr>
      <w:rFonts w:ascii="Arial" w:hAnsi="Arial"/>
      <w:b/>
      <w:sz w:val="38"/>
      <w:color w:val="1E3A8A"/>
    </w:rPr>
    <w:t>{text}</w:t>
  </w:r>
</w:p>"""
            body_xml_parts.append(p_xml)
            continue

        if line.startswith('## '):
            text = escape_xml(line[3:].strip())
            p_xml = f"""<w:p>
  <w:pPr>
    <w:pStyle w:val="Heading2"/>
    <w:spacing w:before="280" w:after="120"/>
  </w:pPr>
  <w:r>
    <w:rPr>
      <w:rFonts w:ascii="Arial" w:hAnsi="Arial"/>
      <w:b/>
      <w:sz w:val="30"/>
      <w:color w:val="0369A1"/>
    </w:rPr>
    <w:t>{text}</w:t>
  </w:r>
</w:p>"""
            body_xml_parts.append(p_xml)
            continue

        if line.startswith('### '):
            text = escape_xml(line[4:].strip())
            p_xml = f"""<w:p>
  <w:pPr>
    <w:pStyle w:val="Heading3"/>
    <w:spacing w:before="220" w:after="100"/>
  </w:pPr>
  <w:r>
    <w:rPr>
      <w:rFonts w:ascii="Arial" w:hAnsi="Arial"/>
      <w:b/>
      <w:sz w:val="26"/>
      <w:color w:val="0F766E"/>
    </w:rPr>
    <w:t>{text}</w:t>
  </w:r>
</w:p>"""
            body_xml_parts.append(p_xml)
            continue

        if line.startswith('#### '):
            text = escape_xml(line[5:].strip())
            p_xml = f"""<w:p>
  <w:pPr>
    <w:spacing w:before="180" w:after="80"/>
  </w:pPr>
  <w:r>
    <w:rPr>
      <w:rFonts w:ascii="Arial" w:hAnsi="Arial"/>
      <w:b/>
      <w:sz w:val="23"/>
      <w:color w:val="334155"/>
    </w:rPr>
    <w:t>{text}</w:t>
  </w:r>
</w:p>"""
            body_xml_parts.append(p_xml)
            continue

        # Bullet items
        is_bullet = False
        bullet_text = ""
        if line.strip().startswith('* ') or line.strip().startswith('- '):
            is_bullet = True
            bullet_text = line.strip()[2:]
        elif re.match(r'^\d+\.\s+', line.strip()):
            is_bullet = True
            bullet_text = re.sub(r'^\d+\.\s+', '', line.strip())

        if is_bullet:
            # Parse formatting in bullet
            runs_xml = parse_formatted_runs(bullet_text)
            p_xml = f"""<w:p>
  <w:pPr>
    <w:pStyle w:val="ListParagraph"/>
    <w:numPr>
      <w:ilvl w:val="0"/>
      <w:numId w:val="1"/>
    </w:numPr>
    <w:spacing w:before="40" w:after="60" w:line="260" w:lineRule="auto"/>
    <w:ind w:left="480"/>
  </w:pPr>
  <w:r>
    <w:rPr>
      <w:rFonts w:ascii="Arial" w:hAnsi="Arial"/>
      <w:color w:val="0284C7"/>
      <w:sz w:val="21"/>
    </w:rPr>
    <w:t>• </w:t>
  </w:r>
  {runs_xml}
</w:p>"""
            body_xml_parts.append(p_xml)
            continue

        # Normal paragraph
        runs_xml = parse_formatted_runs(line.strip())
        p_xml = f"""<w:p>
  <w:pPr>
    <w:spacing w:before="60" w:after="100" w:line="280" w:lineRule="auto"/>
  </w:pPr>
  {runs_xml}
</w:p>"""
        body_xml_parts.append(p_xml)

    if in_table:
        flush_table()
    if in_code_block:
        flush_code_block()

    # Wrap body
    full_document_xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
            xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <w:body>
    {"".join(body_xml_parts)}
    <w:sectPr>
      <w:pgSz w:w="11906" w:h="16838"/>
      <w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720" w:gutter="0"/>
    </w:sectPr>
  </w:body>
</w:document>"""

    content_types_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
</Types>"""

    rels_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"""

    doc_rels_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>"""

    styles_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:docDefaults>
    <w:rPrDefault>
      <w:rPr>
        <w:rFonts w:ascii="Arial" w:eastAsia="Arial" w:hAnsi="Arial" w:cs="Arial"/>
        <w:sz w:val="22"/>
        <w:szCs w:val="22"/>
        <w:color w:val="1E293B"/>
        <w:lang w:val="vi-VN"/>
      </w:rPr>
    </w:rPrDefault>
  </w:docDefaults>
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal">
    <w:name w:val="Normal"/>
    <w:qFormat/>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading1">
    <w:name w:val="heading 1"/>
    <w:basedOn w:val="Normal"/>
    <w:qFormat/>
    <w:pPr>
      <w:spacing w:before="360" w:after="160"/>
    </w:pPr>
    <w:rPr>
      <w:b/>
      <w:sz w:val="38"/>
      <w:color w:val="1E3A8A"/>
    </w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading2">
    <w:name w:val="heading 2"/>
    <w:basedOn w:val="Normal"/>
    <w:qFormat/>
    <w:pPr>
      <w:spacing w:before="280" w:after="120"/>
    </w:pPr>
    <w:rPr>
      <w:b/>
      <w:sz w:val="30"/>
      <w:color w:val="0369A1"/>
    </w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading3">
    <w:name w:val="heading 3"/>
    <w:basedOn w:val="Normal"/>
    <w:qFormat/>
    <w:pPr>
      <w:spacing w:before="220" w:after="100"/>
    </w:pPr>
    <w:rPr>
      <w:b/>
      <w:sz w:val="26"/>
      <w:color w:val="0F766E"/>
    </w:rPr>
  </w:style>
</w:styles>"""

    with zipfile.ZipFile(docx_path, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('[Content_Types].xml', content_types_xml)
        z.writestr('_rels/.rels', rels_xml)
        z.writestr('word/_rels/document.xml.rels', doc_rels_xml)
        z.writestr('word/styles.xml', styles_xml)
        z.writestr('word/document.xml', full_document_xml)

    print(f"Created docx successfully at: {docx_path}")

def parse_formatted_runs(text):
    # Regex pattern to match bold (**text**), inline code (`code`), italic (*text*)
    token_pattern = re.compile(r'(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)')
    tokens = token_pattern.split(text)
    runs_xml = []
    
    for token in tokens:
        if not token:
            continue
        if token.startswith('**') and token.endswith('**') and len(token) > 4:
            content = escape_xml(token[2:-2])
            runs_xml.append(f"""<w:r>
  <w:rPr><w:b/><w:sz w:val="22"/><w:color w:val="0F172A"/></w:rPr>
  <w:t xml:space="preserve">{content}</w:t>
</w:r>""")
        elif token.startswith('`') and token.endswith('`') and len(token) > 2:
            content = escape_xml(token[1:-1])
            runs_xml.append(f"""<w:r>
  <w:rPr>
    <w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/>
    <w:sz w:val="20"/>
    <w:color w:val="0369A1"/>
    <w:shd w:val="clear" w:color="auto" w:fill="F1F5F9"/>
  </w:rPr>
  <w:t xml:space="preserve">{content}</w:t>
</w:r>""")
        elif token.startswith('*') and token.endswith('*') and len(token) > 2:
            content = escape_xml(token[1:-1])
            runs_xml.append(f"""<w:r>
  <w:rPr><w:i/><w:sz w:val="22"/><w:color w:val="475569"/></w:rPr>
  <w:t xml:space="preserve">{content}</w:t>
</w:r>""")
        else:
            content = escape_xml(token)
            runs_xml.append(f"""<w:r>
  <w:rPr><w:sz w:val="22"/><w:color w:val="1E293B"/></w:rPr>
  <w:t xml:space="preserve">{content}</w:t>
</w:r>""")
            
    return "".join(runs_xml)

if __name__ == '__main__':
    src = '/home/nguyenaimung/waf-project/DLU_WAF_ENTERPRISE_SYSTEM_MANUAL.md'
    dst = '/home/nguyenaimung/waf-project/DLU_WAF_ENTERPRISE_SYSTEM_MANUAL.docx'
    build_docx(src, dst)
