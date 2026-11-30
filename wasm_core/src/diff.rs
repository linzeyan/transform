//! Text Diff: two texts compared line by line (patience, as git does), and each
//! run of changed lines compared word by word, so a long line says which of its
//! words changed rather than only that it did.

use std::time::Duration;

use serde::Serialize;
use similar::{Algorithm, ChangeTag, DiffTag, Instant, TextDiff};

/// The whole comparison's time budget. Past it similar settles for a coarser
/// answer (bigger blocks, whole lines instead of words) instead of hanging on
/// two long texts with nothing in common.
const TIMEOUT: Duration = Duration::from_secs(2);

/// A run of a changed line's text. `changed` marks words that are not in the
/// line it was compared with; a line with no counterpart has none marked, as
/// all of it is new.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Segment {
    pub text: String,
    pub changed: bool,
}

/// Lines that differ at one place: removed from the old text, added in the new
/// one, or both. Lines between two blocks are the same on both sides.
#[derive(Serialize, Debug)]
pub struct DiffBlock {
    /// 0-based index of the block's first old line, or of the old line it
    /// comes before when it only adds lines.
    pub old_start: usize,
    /// The same for the new text.
    pub new_start: usize,
    pub old: Vec<Vec<Segment>>,
    pub new: Vec<Vec<Segment>>,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct DiffStats {
    pub additions: usize,
    pub deletions: usize,
    pub unchanged: usize,
}

#[derive(Serialize, Debug)]
pub struct DiffResult {
    pub blocks: Vec<DiffBlock>,
    pub stats: DiffStats,
}

/// Lines as `str::lines` cuts them: `\n` or `\r\n` ends a line, and a final one
/// does not start another. The page cuts its text the same way to show the
/// unchanged lines, which are not sent back.
pub fn generate_diff(old_text: &str, new_text: &str) -> DiffResult {
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    let deadline = Instant::now().checked_add(TIMEOUT);
    let mut config = TextDiff::configure();
    config.algorithm(Algorithm::Patience);
    if let Some(deadline) = deadline {
        config.deadline(deadline);
    }
    let diff = config.diff_slices(&old_lines, &new_lines);

    let mut blocks = Vec::new();
    let mut stats = DiffStats {
        additions: 0,
        deletions: 0,
        unchanged: 0,
    };
    for op in diff.ops() {
        if op.tag() == DiffTag::Equal {
            stats.unchanged += op.old_range().len();
            continue;
        }
        let mut block = DiffBlock {
            old_start: op.old_range().start,
            new_start: op.new_range().start,
            old: Vec::new(),
            new: Vec::new(),
        };
        // Shares the line diff's deadline: a fresh one per block would let a
        // thousand blocks take a thousand budgets.
        for change in diff.iter_inline_changes_deadline(op, deadline) {
            let mut line: Vec<Segment> = Vec::new();
            for (changed, text) in change.iter_strings_lossy() {
                // Words come one by one; a run of them reads, and travels, as one.
                match line.last_mut() {
                    Some(last) if last.changed == changed => last.text.push_str(&text),
                    _ => line.push(Segment {
                        text: text.into_owned(),
                        changed,
                    }),
                }
            }
            match change.tag() {
                ChangeTag::Delete => block.old.push(line),
                ChangeTag::Insert => block.new.push(line),
                ChangeTag::Equal => {}
            }
        }
        stats.deletions += block.old.len();
        stats.additions += block.new.len();
        blocks.push(block);
    }
    DiffResult { blocks, stats }
}

/// The same comparison as a unified patch, for copying: three lines of context,
/// hunks split where the changes are further apart, empty when nothing differs.
pub fn generate_unified_diff(
    old_text: &str,
    new_text: &str,
    old_name: &str,
    new_name: &str,
) -> String {
    TextDiff::configure()
        .algorithm(Algorithm::Patience)
        .timeout(TIMEOUT)
        .diff_lines(old_text, new_text)
        .unified_diff()
        .context_radius(3)
        .header(old_name, new_name)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(text: &str, changed: bool) -> Segment {
        Segment {
            text: text.to_string(),
            changed,
        }
    }

    #[test]
    fn identical_texts_have_no_blocks() {
        let text = "line 1\nline 2\nline 3";
        let result = generate_diff(text, text);
        assert!(result.blocks.is_empty());
        assert_eq!(
            result.stats,
            DiffStats {
                additions: 0,
                deletions: 0,
                unchanged: 3
            }
        );
    }

    // The point of the tool: in a long line, only the words that changed stand out.
    #[test]
    fn a_changed_line_marks_only_its_changed_words() {
        let result = generate_diff(
            "The quick brown fox jumps over the lazy dog.\nsame",
            "The quick brown cat jumps over the lazy dog!\nsame",
        );
        assert_eq!(result.blocks.len(), 1);
        let block = &result.blocks[0];
        assert_eq!((block.old_start, block.new_start), (0, 0));
        assert_eq!(
            block.old,
            vec![vec![
                seg("The quick brown ", false),
                seg("fox", true),
                seg(" jumps over the lazy dog", false),
                seg(".", true),
            ]]
        );
        assert_eq!(
            block.new,
            vec![vec![
                seg("The quick brown ", false),
                seg("cat", true),
                seg(" jumps over the lazy dog", false),
                seg("!", true),
            ]]
        );
    }

    // Chinese has no spaces: split on whitespace, the whole sentence would be one
    // word and every changed sentence would be marked end to end.
    #[test]
    fn cjk_text_is_compared_character_by_character() {
        let result = generate_diff("今天天氣很好，我們去公園。", "今天天氣不錯，我們去公園。");
        let changed: Vec<&str> = result.blocks[0].new[0]
            .iter()
            .filter(|s| s.changed)
            .map(|s| s.text.as_str())
            .collect();
        assert_eq!(changed, vec!["不錯"]);
    }

    #[test]
    fn added_and_removed_lines_are_not_word_marked() {
        let result = generate_diff("a\nb\nc", "a\nc\nd");
        assert_eq!(result.blocks.len(), 2);
        assert_eq!(
            (result.blocks[0].old_start, result.blocks[0].new_start),
            (1, 1)
        );
        assert_eq!(result.blocks[0].old, vec![vec![seg("b", false)]]);
        assert!(result.blocks[0].new.is_empty());
        assert_eq!(
            (result.blocks[1].old_start, result.blocks[1].new_start),
            (3, 2)
        );
        assert!(result.blocks[1].old.is_empty());
        assert_eq!(result.blocks[1].new, vec![vec![seg("d", false)]]);
        assert_eq!(
            result.stats,
            DiffStats {
                additions: 1,
                deletions: 1,
                unchanged: 2
            }
        );
    }

    #[test]
    fn empty_sides() {
        assert!(generate_diff("", "").blocks.is_empty());
        let added = generate_diff("", "new content");
        assert_eq!(added.stats.additions, 1);
        assert_eq!(added.stats.deletions, 0);
        let removed = generate_diff("old content", "");
        assert_eq!(removed.stats.additions, 0);
        assert_eq!(removed.stats.deletions, 1);
    }

    // The page cuts its own text into lines for the unchanged ones; a line
    // ending that counted as a change would also shift every index after it.
    #[test]
    fn crlf_and_lf_are_the_same_line_ending() {
        let result = generate_diff("line 1\r\nline 2\r\n", "line 1\nline 2\n");
        assert!(result.blocks.is_empty());
        assert_eq!(result.stats.unchanged, 2);
    }

    #[test]
    fn unified_diff_has_headers_and_changed_lines() {
        let diff = generate_unified_diff(
            "line 1\nline 2\nline 3",
            "line 1\nline 2\nline 4",
            "a/file.txt",
            "b/file.txt",
        );
        assert!(diff.starts_with("--- a/file.txt\n+++ b/file.txt\n@@ -1,3 +1,3 @@\n"));
        assert!(diff.contains("\n-line 3\n"));
        assert!(diff.contains("\n+line 4\n"));
    }

    // Changes far apart are separate hunks, not one hunk carrying everything between.
    #[test]
    fn unified_diff_splits_distant_changes_into_hunks() {
        let old: String = (1..=20).map(|n| format!("line {n}\n")).collect();
        let new = old
            .replace("line 2\n", "line two\n")
            .replace("line 19\n", "line nineteen\n");
        let diff = generate_unified_diff(&old, &new, "a", "b");
        assert_eq!(diff.matches("\n@@ ").count(), 2);
        assert!(!diff.contains(" line 10\n"));
    }

    #[test]
    fn unified_diff_of_identical_texts_is_empty() {
        let text = "line 1\nline 2";
        assert!(generate_unified_diff(text, text, "a/f.txt", "b/f.txt").is_empty());
    }
}
