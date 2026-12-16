//! تجميع النتائج في تقرير موحد (نصي + JSON مبسّط بدون اعتماديات خارجية).

use std::collections::BTreeMap;

/// تقرير منظم يبني نفسه أثناء التحليل.
pub struct Report {
    title: String,
    /// أقسام التقرير: name → lines.
    sections: BTreeMap<String, Vec<String>>,
}

impl Report {
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            sections: BTreeMap::new(),
        }
    }

    /// إضافة سطر لقسم معيّن (ينشئ القسم إن لم يوجد).
    pub fn add_line(&mut self, section: &str, line: impl Into<String>) {
        self.sections
            .entry(section.to_string())
            .or_default()
            .push(line.into());
    }

    /// إضافة قسم كامل كنص متعدد الأسطر.
    pub fn add_section(&mut self, section: &str, content: impl Into<String>) {
        let text = content.into();
        for line in text.lines() {
            self.add_line(section, line);
        }
    }

    /// إخراج التقرير كنص منسّق.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("=== {} ===\n\n", self.title));
        for (name, lines) in &self.sections {
            out.push_str(&format!("[{}] ({} lines)\n", name, lines.len()));
            for l in lines {
                out.push_str("  ");
                out.push_str(l);
                out.push('\n');
            }
            out.push('\n');
        }
        out
    }

    /// إخراج JSON مبسّط (أقسام → مصفوفة أسطر).
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\n");
        out.push_str(&format!("  \"title\": {:?},\n", self.title));
        out.push_str("  \"sections\": {\n");
        for (i, (name, lines)) in self.sections.iter().enumerate() {
            out.push_str(&format!("    {:?}: [\n", name));
            for (j, l) in lines.iter().enumerate() {
                let comma = if j + 1 == lines.len() { "" } else { "," };
                out.push_str(&format!("      {:?}{}\n", l, comma));
            }
            let comma = if i + 1 == self.sections.len() { "" } else { "," };
            out.push_str(&format!("    ]{}\n", comma));
        }
        out.push_str("  }\n}\n");
        out
    }

    /// حفظ التقرير في ملف.
    pub fn save(&self, path: &str, json: bool) -> std::io::Result<()> {
        let content = if json { self.to_json() } else { self.to_text() };
        std::fs::write(path, content)
    }
}
