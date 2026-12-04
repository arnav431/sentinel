from docx import Document

path = r"C:\Users\arnav\Downloads\sentinel\Sentinel_MDC_Project_Report.docx"
doc = Document(path)
for p in list(doc.paragraphs):
    if "Sentinel project repository" in p.text or "Local project sources" in p.text:
        p._element.getparent().remove(p._element)
doc.save(path)
print(path)
