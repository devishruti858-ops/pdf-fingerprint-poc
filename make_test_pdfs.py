from pypdf import PdfWriter
from pypdf.generic import ArrayObject, DecodedStreamObject, DictionaryObject, FloatObject, NameObject

POINTS_PER_MM = 72.0 / 25.4


def create_contract_pdf(
    filename: str,
    line2_text: str,
    sig_x_mm: float = 50.0,
    font_name: str = "/Helvetica",
    append_shadow_eof: bool = False,
    inject_javascript: bool = False,
    inject_invisible_text: bool = False,
):
    writer = PdfWriter()

    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject(font_name),
        }
    )
    font_ref = writer._add_object(font)

    # Page 1
    p1 = writer.add_blank_page(width=612, height=792)
    p1[NameObject("/Resources")] = DictionaryObject(
        {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref})}
    )
    s1 = DecodedStreamObject()
    s1.set_data(b"BT /F1 14 Tf 50 700 Td (Page 1: Service Agreement between Alice and Bob.) Tj ET")
    p1[NameObject("/Contents")] = writer._add_object(s1)

    # Page 2
    p2 = writer.add_blank_page(width=612, height=792)
    p2[NameObject("/Resources")] = DictionaryObject(
        {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref})}
    )
    s2 = DecodedStreamObject()
    stream_code = f"BT /F1 14 Tf 50 700 Td ({line2_text}) Tj ET"
    if inject_invisible_text:
        stream_code += " BT /F1 14 Tf 3 Tr 50 680 Td (HIDDEN_PARSER_INJECTION) Tj ET"
    s2.set_data(stream_code.encode("latin-1"))
    p2[NameObject("/Contents")] = writer._add_object(s2)

    x1 = sig_x_mm * POINTS_PER_MM
    y1 = 100.0 * POINTS_PER_MM
    x2 = (sig_x_mm + 60.0) * POINTS_PER_MM
    y2 = 120.0 * POINTS_PER_MM

    sig_widget = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Annot"),
            NameObject("/Subtype"): NameObject("/Widget"),
            NameObject("/FT"): NameObject("/Sig"),
            NameObject("/T"): NameObject("/ClientSignatureBox"),
            NameObject("/Rect"): ArrayObject(
                [FloatObject(x1), FloatObject(y1), FloatObject(x2), FloatObject(y2)]
            ),
        }
    )
    p2[NameObject("/Annots")] = ArrayObject([writer._add_object(sig_widget)])

    if inject_javascript:
        writer._root_object[NameObject("/OpenAction")] = DictionaryObject(
            {
                NameObject("/S"): NameObject("/JavaScript"),
                NameObject("/JS"): NameObject("(app.alert('Dynamic value spoof');)"),
            }
        )

    with open(filename, "wb") as f:
        writer.write(f)
        if append_shadow_eof:
            f.write(b"\n% Stealth incremental update appended after EOF\n%%EOF\n")


if __name__ == "__main__":
    create_contract_pdf("contract_original.pdf", "Page 2: Total payable amount is USD 5,000.")
    create_contract_pdf("contract_space_tampered.pdf", "Page 2: Total payable amount is USD  5,000.")
    create_contract_pdf("contract_sig_shifted.pdf", "Page 2: Total payable amount is USD 5,000.", sig_x_mm=51.0)
    create_contract_pdf("contract_font_swapped.pdf", "Page 2: Total payable amount is USD 5,000.", font_name="/Courier")
    create_contract_pdf("contract_shadow_eof.pdf", "Page 2: Total payable amount is USD 5,000.", append_shadow_eof=True)
    create_contract_pdf("contract_js_attack.pdf", "Page 2: Total payable amount is USD 5,000.", inject_javascript=True)
    create_contract_pdf("contract_invisible_text.pdf", "Page 2: Total payable amount is USD 5,000.", inject_invisible_text=True)
    print("Generated all 7 forensic test PDFs.")