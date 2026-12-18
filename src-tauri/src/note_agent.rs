use serde_json::Value;

use crate::storage::{AiNoteActionKind, NoteRecord};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedNoteAction {
  pub kind: AiNoteActionKind,
  pub note_id: Option<String>,
  pub title: Option<String>,
  pub content: Option<String>,
  pub tags: Option<Vec<String>>,
  pub pinned: Option<bool>,
}

pub fn build_note_index_prompt(notes: &[NoteRecord]) -> String {
  let mut sorted: Vec<&NoteRecord> = notes.iter().collect();
  sorted.sort_by(|a, b| {
    b.pinned
      .cmp(&a.pinned)
      .then_with(|| b.updated_at_ms.cmp(&a.updated_at_ms))
  });

  let mut lines = Vec::new();
  if sorted.is_empty() {
    lines.push("(Buku catatan saat ini kosong)".to_string());
  } else {
    for note in sorted.into_iter().take(30) {
      let tags_str = if note.tags.is_empty() {
        String::new()
      } else {
        format!(
          " {}",
          note
            .tags
            .iter()
            .take(4)
            .map(|t| format!("#{t}"))
            .collect::<Vec<_>>()
            .join(" ")
        )
      };
      let flat = note
        .content
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
      let snippet: String = flat.chars().take(60).collect();
      let pin_mark = if note.pinned { "★ " } else { "" };
      lines.push(format!(
        "- [id:{}] {}{}{} | Ringkasan: {}",
        note.id, pin_mark, note.title, tags_str, snippet
      ));
    }
  }

  format!(
    "[Daftar buku catatan global]\n{}\n\n[Protokol baca-tulis buku catatan]\nHanya bila pengguna secara eksplisit meminta membaca, mencatat, merapikan, mengubah, atau menghapus catatan, atau bila kesimpulan penting perlu disimpan ke buku catatan, kamu boleh melampirkan blok kode ```note_action dalam balasan (pada tanya-jawab biasa jangan mengubah catatan sembarangan):\n- Buat baru: {{\"action\":\"create\",\"title\":\"Judul\",\"content\":\"Badan Markdown\",\"tags\":[\"label\"],\"pinned\":false}}\n- Tambahkan: {{\"action\":\"append\",\"noteId\":\"ID catatan\",\"title\":\"atau cocokkan menurut judul\",\"content\":\"Isi tambahan\"}}\n- Tulis ulang (perlu konfirmasi pengguna): {{\"action\":\"replace\",\"noteId\":\"ID catatan\",\"title\":\"Judul baru opsional\",\"content\":\"Badan baru lengkap\",\"tags\":[\"opsional\"]}}\n- Hapus (perlu konfirmasi pengguna): {{\"action\":\"delete\",\"noteId\":\"ID catatan\",\"title\":\"atau cocokkan menurut judul\"}}\n- Baca isi lengkap (sistem otomatis mengembalikan isi lengkap kepadamu untuk melanjutkan jawaban): {{\"action\":\"read\",\"noteId\":\"ID catatan\",\"title\":\"atau cocokkan menurut judul\"}}\nMendukung satu objek, array JSON, atau {{\"actions\":[...]}}; satu balasan paling banyak melaksanakan 5 tindakan.",
    lines.join("\n")
  )
}

fn parse_action_kind(raw: &str) -> Option<AiNoteActionKind> {
  match raw.trim().to_ascii_lowercase().as_str() {
    "create" | "new" | "add" => Some(AiNoteActionKind::Create),
    "append" | "append_note" => Some(AiNoteActionKind::Append),
    "replace" | "update" | "overwrite" | "edit" => Some(AiNoteActionKind::Replace),
    "delete" | "remove" | "del" => Some(AiNoteActionKind::Delete),
    "read" | "get" | "open" | "fetch" => Some(AiNoteActionKind::Read),
    _ => None,
  }
}

fn non_empty_str(v: Option<&Value>) -> Option<String> {
  v.and_then(|x| x.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string)
}

fn raw_text_str(v: Option<&Value>) -> Option<String> {
  v.and_then(|x| x.as_str())
    .map(|s| s.trim_matches('\r'))
    .filter(|s| !s.trim().is_empty())
    .map(ToString::to_string)
}

fn parse_single_action_value(val: &Value) -> Option<ParsedNoteAction> {
  let obj = val.as_object()?;
  let kind_str = obj
    .get("action")
    .or_else(|| obj.get("kind"))
    .or_else(|| obj.get("op"))
    .and_then(|v| v.as_str())?;
  let kind = parse_action_kind(kind_str)?;

  let note_id = non_empty_str(
    obj
      .get("noteId")
      .or_else(|| obj.get("note_id"))
      .or_else(|| obj.get("id")),
  );
  let title = non_empty_str(obj.get("title"));
  let content = raw_text_str(
    obj
      .get("content")
      .or_else(|| obj.get("body"))
      .or_else(|| obj.get("text")),
  );
  let tags = obj.get("tags").and_then(|v| v.as_array()).map(|arr| {
    arr
      .iter()
      .filter_map(|t| t.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(|s| s.chars().take(24).collect::<String>())
      .take(10)
      .collect::<Vec<_>>()
  });
  let pinned = obj.get("pinned").and_then(|v| v.as_bool());

  Some(ParsedNoteAction {
    kind,
    note_id,
    title,
    content,
    tags,
    pinned,
  })
}

pub fn find_closing_fence_line(body: &str) -> Option<(usize, usize)> {
  let mut offset = 0usize;
  for line in body.split_inclusive('\n') {
    if line.trim() == "```" {
      return Some((offset, offset + line.len()));
    }
    offset += line.len();
  }
  if !body.ends_with('\n') {
    if let Some(last_nl) = body.rfind('\n') {
      let last_line = &body[last_nl + 1..];
      if last_line.trim() == "```" {
        return Some((last_nl + 1, body.len()));
      }
    } else if body.trim() == "```" {
      return Some((0, body.len()));
    }
  }
  None
}

pub fn parse_note_actions(reply: &str) -> Vec<ParsedNoteAction> {
  let mut out = Vec::new();
  let mut rest = reply;

  while let Some(start_idx) = rest.find("```") {
    let after_fence = &rest[start_idx + 3..];
    let Some(newline_idx) = after_fence.find('\n') else {
      break;
    };
    let lang = after_fence[..newline_idx].trim().to_ascii_lowercase();
    let body_start = &after_fence[newline_idx + 1..];
    let (block_end, next_offset) = if let Some((line_start, line_end)) = find_closing_fence_line(body_start) {
      (line_start, line_end)
    } else if let Some(fallback_end) = body_start.find("```") {
      (fallback_end, fallback_end + 3)
    } else {
      break;
    };
    let block_body = body_start[..block_end].trim();
    rest = &body_start[next_offset..];

    if lang != "note_action" && lang != "note-action" && lang != "noteaction" {
      continue;
    }
    if block_body.is_empty() {
      continue;
    }

    let Ok(json_val) = serde_json::from_str::<Value>(block_body) else {
      continue;
    };

    if let Some(arr) = json_val.as_array() {
      for item in arr {
        if let Some(act) = parse_single_action_value(item) {
          out.push(act);
          if out.len() >= 5 {
            return out;
          }
        }
      }
    } else if let Some(actions_arr) = json_val
      .as_object()
      .and_then(|o| o.get("actions"))
      .and_then(|v| v.as_array())
    {
      for item in actions_arr {
        if let Some(act) = parse_single_action_value(item) {
          out.push(act);
          if out.len() >= 5 {
            return out;
          }
        }
      }
    } else if let Some(act) = parse_single_action_value(&json_val) {
      out.push(act);
      if out.len() >= 5 {
        return out;
      }
    }
  }

  out
}

pub fn resolve_target_note<'a>(
  notes: &'a [NoteRecord],
  note_id: Option<&str>,
  title: Option<&str>,
) -> Option<&'a NoteRecord> {
  if let Some(raw_id) = note_id.map(str::trim).filter(|s| !s.is_empty()) {
    if let Some(exact) = notes.iter().find(|n| n.id.eq_ignore_ascii_case(raw_id)) {
      return Some(exact);
    }
    let mut ambiguous_prefix = false;
    if raw_id.len() >= 6 {
      let lower = raw_id.to_ascii_lowercase();
      let prefix_matches: Vec<&NoteRecord> = notes
        .iter()
        .filter(|n| n.id.to_ascii_lowercase().starts_with(&lower))
        .collect();
      if prefix_matches.len() == 1 {
        return Some(prefix_matches[0]);
      }
      if prefix_matches.len() > 1 {
        ambiguous_prefix = true;
      }
    }
    if !ambiguous_prefix {
      return None;
    }
  }

  if let Some(raw_title) = title.map(str::trim).filter(|s| !s.is_empty()) {
    let lower_title = raw_title.to_lowercase();
    let title_matches: Vec<&NoteRecord> = notes
      .iter()
      .filter(|n| n.title.trim().to_lowercase() == lower_title)
      .collect();
    if title_matches.len() == 1 {
      return Some(title_matches[0]);
    }
  }

  None
}

pub fn build_read_followup_prompt(
  original_user_msg: &str,
  read_results: &[(String, String, String)],
) -> String {
  let mut notes_sections = Vec::with_capacity(read_results.len());
  for (nid, title, content) in read_results.iter().take(2) {
    let trimmed = if content.chars().count() > 8000 {
      let cut: String = content.chars().take(8000).collect();
      format!("{cut}\n…(badan terlalu panjang, dipotong)")
    } else {
      content.clone()
    };
    notes_sections.push(format!("### 《{title}》 (id:{nid})\n{trimmed}"));
  }

  let question = original_user_msg.trim();
  let q_part = if question.is_empty() {
    "(lihat percakapan di atas)".to_string()
  } else {
    question.to_string()
  };

  format!(
    "[Kiriman balik sistem: isi lengkap catatan berikut sudah dibacakan untukmu]\n{}\n\n[Pertanyaan awal pengguna]\n{}\n\nBerdasarkan isi lengkap catatan di atas, berikan jawaban akhir secara langsung; bila pengguna meminta mengubah atau menyimpan isi, keluarkan create/append/replace/delete sesuai protokol, dan jangan mengulang read untuk catatan yang sama.",
    notes_sections.join("\n\n---\n\n"),
    q_part
  )
}

#[cfg(test)]
mod tests {
  use super::*;

  fn sample_note(id: &str, title: &str, content: &str, pinned: bool, updated: u64) -> NoteRecord {
    NoteRecord {
      id: id.to_string(),
      title: title.to_string(),
      content: content.to_string(),
      tags: vec!["架构".to_string()],
      pinned,
      source_label: None,
      created_at_ms: 100,
      updated_at_ms: updated,
    }
  }

  #[test]
  fn build_index_empty_and_non_empty() {
    let empty = build_note_index_prompt(&[]);
    assert!(empty.contains("(Buku catatan saat ini kosong)"));
    assert!(empty.contains("```note_action"));

    let notes = vec![
      sample_note("11111111-aaaa-bbbb-cccc-000000000001", "普通笔记", "普通正文", false, 300),
      sample_note("22222222-aaaa-bbbb-cccc-000000000002", "置顶笔记", "置顶内容\n第二行", true, 200),
    ];
    let idx = build_note_index_prompt(&notes);
    let pin_pos = idx.find("置顶笔记").unwrap();
    let norm_pos = idx.find("普通笔记").unwrap();
    assert!(pin_pos < norm_pos);
    assert!(idx.contains("[id:22222222-aaaa-bbbb-cccc-000000000002] ★ 置顶笔记 #架构"));
  }

  #[test]
  fn parse_single_array_envelope_and_limit() {
    let reply = r#"
好的，已记录：

```NOTE_ACTION
{"action":"create","title":"会议纪要","content":"第一条\n第二条","tags":["会议"],"pinned":true}
```

忽略普通 json：
```json
{"action":"delete","title":"不应该被解析"}
```

```note_action
[
  {"kind":"append","noteId":"abc12345","body":"追加一行"},
  {"op":"replace","title":"旧标题","text":"新正文"},
  {"action":"delete","note_id":"del999"},
  {"action":"read","title":"参考资料"},
  {"action":"create","title":"第六条应被截断","content":"ignore"}
]
```
"#;
    let parsed = parse_note_actions(reply);
    assert_eq!(parsed.len(), 5);
    assert_eq!(parsed[0].kind, AiNoteActionKind::Create);
    assert_eq!(parsed[0].title.as_deref(), Some("会议纪要"));
    assert_eq!(parsed[0].pinned, Some(true));

    assert_eq!(parsed[1].kind, AiNoteActionKind::Append);
    assert_eq!(parsed[1].note_id.as_deref(), Some("abc12345"));
    assert_eq!(parsed[1].content.as_deref(), Some("追加一行"));

    assert_eq!(parsed[2].kind, AiNoteActionKind::Replace);
    assert_eq!(parsed[3].kind, AiNoteActionKind::Delete);
    assert_eq!(parsed[4].kind, AiNoteActionKind::Read);

    let envelope = r#"```note_action
{"actions":[{"action":"read","noteId":"n1"}]}
```"#;
    let env_parsed = parse_note_actions(envelope);
    assert_eq!(env_parsed.len(), 1);
    assert_eq!(env_parsed[0].kind, AiNoteActionKind::Read);
    assert_eq!(env_parsed[0].note_id.as_deref(), Some("n1"));

    let bad = "```note_action\n{not json}\n```";
    assert!(parse_note_actions(bad).is_empty());
  }

  #[test]
  fn resolve_note_by_exact_prefix_and_title() {
    let notes = vec![
      sample_note("abcdef12-3456-7890-aaaa-000000000001", "Rust 学习", "内容1", false, 10),
      sample_note("abcdef99-3456-7890-aaaa-000000000002", "API Design", "内容2", false, 20),
    ];
    assert_eq!(
      resolve_target_note(&notes, Some("ABCDEF12-3456-7890-AAAA-000000000001"), None).map(|n| n.id.as_str()),
      Some("abcdef12-3456-7890-aaaa-000000000001")
    );
    assert_eq!(
      resolve_target_note(&notes, Some("abcdef99"), None).map(|n| n.title.as_str()),
      Some("API Design")
    );
    // 歧义前缀不匹配，继续走标题匹配
    assert_eq!(
      resolve_target_note(&notes, Some("abcdef"), Some("rust 学习")).map(|n| n.title.as_str()),
      Some("Rust 学习")
    );
  }
}
