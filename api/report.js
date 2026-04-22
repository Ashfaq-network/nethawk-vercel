const PDFDocument = require("pdfkit");

const SEVERITY_COLORS = {
  critical: [220, 53, 69],
  high: [253, 126, 20],
  medium: [255, 193, 7],
  low: [25, 135, 84],
  info: [13, 110, 253],
};

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

function clean(text, limit = 200) {
  if (!text) return "";
  return String(text).replace(/[^\x20-\x7E]/g, "?").substring(0, limit);
}

module.exports = async (req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") return res.status(200).end();
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  let data = req.body;
  if (!data) {
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      data = JSON.parse(Buffer.concat(chunks).toString());
    } catch (_) {
      return res.status(400).json({ error: "Invalid JSON" });
    }
  }

  try {
    const doc = new PDFDocument({ margin: 50, size: "A4" });
    const buffers = [];
    doc.on("data", (chunk) => buffers.push(chunk));

    await new Promise((resolve) => {
      doc.on("end", resolve);

      // Header background
      doc.rect(0, 0, 595, 80).fill("#060a0f");
      doc.fillColor("#00e5a0").fontSize(22).font("Helvetica-Bold").text("NetHawk Security Report", 50, 20);
      doc.fillColor("#b4c8c3").fontSize(10).font("Helvetica").text("Always Watching Your Web Security", 50, 50);

      // Summary
      doc.fillColor("#000000").moveDown(3);
      doc.fontSize(14).font("Helvetica-Bold").fillColor("#000").text("Scan Summary", 50, 100);
      doc.moveTo(50, 118).lineTo(545, 118).strokeColor("#00e5a0").stroke();

      const meta = [
        ["Target", clean(data.target || "N/A", 60)],
        ["Scanned At", clean(data.scanned_at || "N/A", 40)],
        ["Duration", clean(String(data.scan_duration_seconds || 0) + "s", 15)],
        ["Risk Score", clean(String(data.risk_score || 0) + " / 100", 15)],
        ["Total Findings", clean(String(data.total_findings || 0), 10)],
      ];

      let y = 125;
      meta.forEach(([k, v]) => {
        doc.fontSize(9).font("Helvetica-Bold").fillColor("#000").text(k + ":", 50, y);
        doc.fontSize(9).font("Helvetica").fillColor("#333").text(v, 150, y);
        y += 16;
      });

      // Severity breakdown
      y += 10;
      doc.fontSize(14).font("Helvetica-Bold").fillColor("#000").text("Severity Breakdown", 50, y);
      y += 20;
      doc.moveTo(50, y).lineTo(545, y).strokeColor("#00e5a0").stroke();
      y += 8;

      const counts = data.severity_counts || {};
      SEVERITY_ORDER.forEach((sev) => {
        const [r, g, b] = SEVERITY_COLORS[sev] || [100, 100, 100];
        doc.rect(50, y, 80, 18).fill(`rgb(${r},${g},${b})`);
        doc.fontSize(8).font("Helvetica-Bold").fillColor("#fff").text(sev.toUpperCase(), 55, y + 5);
        doc.rect(135, y, 30, 18).fill("#f5f5f5");
        doc.fontSize(8).font("Helvetica").fillColor("#000").text(String(counts[sev] || 0), 140, y + 5);
        y += 22;
      });

      // Findings
      y += 10;
      doc.fontSize(14).font("Helvetica-Bold").fillColor("#000").text("Vulnerability Findings", 50, y);
      y += 20;
      doc.moveTo(50, y).lineTo(545, y).strokeColor("#00e5a0").stroke();
      y += 8;

      const findings = [...(data.findings || [])].sort(
        (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
      );

      findings.forEach((f) => {
        if (y > 700) { doc.addPage(); y = 50; }
        const sev = f.severity || "info";
        const [r, g, b] = SEVERITY_COLORS[sev] || [100, 100, 100];
        doc.rect(50, y, 495, 20).fill(`rgb(${r},${g},${b})`);
        doc.fontSize(9).font("Helvetica-Bold").fillColor("#fff")
          .text(clean(`[${sev.toUpperCase()}] ${f.type || "Unknown"}`, 70), 55, y + 6);
        y += 24;

        const rows = [
          ["Location", clean(f.location || "", 80)],
          ["CVSS", clean(String(f.cvss || "N/A"), 10)],
        ];
        rows.forEach(([k, v]) => {
          if (y > 720) { doc.addPage(); y = 50; }
          doc.fontSize(8).font("Helvetica-Bold").fillColor("#000").text(k + ":", 55, y);
          doc.fontSize(8).font("Helvetica").fillColor("#333").text(v, 110, y, { width: 430 });
          y += 14;
        });

        if (y > 700) { doc.addPage(); y = 50; }
        doc.fontSize(8).font("Helvetica-Bold").fillColor("#000").text("Description:", 55, y);
        y += 12;
        doc.fontSize(8).font("Helvetica").fillColor("#333")
          .text(clean(f.description || "", 300), 65, y, { width: 475 });
        y += doc.heightOfString(clean(f.description || "", 300), { width: 475 }) + 6;

        if (y > 700) { doc.addPage(); y = 50; }
        doc.fontSize(8).font("Helvetica-Bold").fillColor("#000").text("Fix:", 55, y);
        y += 12;
        doc.fontSize(8).font("Helvetica").fillColor("#333")
          .text(clean(f.remediation || "", 300), 65, y, { width: 475 });
        y += doc.heightOfString(clean(f.remediation || "", 300), { width: 475 }) + 10;
      });

      // Footer
      doc.fontSize(7).font("Helvetica-Oblique").fillColor("#999")
        .text("NetHawk - For authorized security testing only. Built by Ashfaq Ahmed.", 50, 820, { align: "center" });

      doc.end();
    });

    const pdfBuffer = Buffer.concat(buffers);
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", "attachment; filename=nethawk_report.pdf");
    res.setHeader("Content-Length", pdfBuffer.length);
    return res.status(200).send(pdfBuffer);

  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
};
