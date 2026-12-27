//! The follow-up menu after a bare `privr` check.
//!
//! Every choice is a numbered, plain-language line, and only applicable
//! choices appear. A choice selects a command that still previews and asks
//! before any change. Enter, end of input, unknown text and ambiguous words
//! select nothing, so they can never write, delete or elevate.

use std::fmt::Write as _;

/// A follow-up the person can choose after the check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Action {
    /// Review everyday cleanup and eligible privacy fixes together (`tidy`).
    Tidy,
    /// Show the privacy change plan, then ask before applying it.
    Plan,
    /// Preview everyday cleanup, then ask before deleting.
    QuickClean,
    /// Show the evidence behind the summary.
    Details,
    /// Thorough cleanup, which may empty the Recycle Bin and ask for elevation.
    ThoroughClean,
}

impl Action {
    fn label(self) -> &'static str {
        match self {
            Self::Tidy => "Review everyday cleanup and privacy fixes together",
            Self::Plan => "Preview privacy changes",
            Self::QuickClean => "Preview everyday cleanup (no administrator needed)",
            Self::Details => "See check details",
            Self::ThoroughClean => {
                "Advanced: thorough cleanup (permanent, may ask for administrator)"
            }
        }
    }

    /// Short words kept from the earlier letter menu. Each maps to exactly one
    /// action; `clean` and `purge` are ambiguous and map to nothing.
    fn aliases(self) -> &'static [&'static str] {
        match self {
            Self::Tidy => &["b", "both", "tidy"],
            Self::Plan => &["d", "p", "plan", "diff"],
            Self::QuickClean => &["c", "quick", "caches"],
            Self::Details => &["e", "details", "explain"],
            Self::ThoroughClean => &["t", "thorough"],
        }
    }
}

/// The applicable actions, in the order shown.
///
/// Without journal storage nothing can change, so only the read-only plan and
/// details remain. Privacy choices appear only when there is drift to review.
pub(crate) fn actions(drift: bool, can_change: bool) -> Vec<Action> {
    let mut list = Vec::new();
    if drift {
        if can_change {
            list.push(Action::Tidy);
        }
        list.push(Action::Plan);
    }
    if can_change {
        list.push(Action::QuickClean);
    }
    list.push(Action::Details);
    if can_change {
        list.push(Action::ThoroughClean);
    }
    list
}

/// Give each action its own number and keep wrapped warnings under its label.
pub(crate) fn render(actions: &[Action], ui: &crate::ui::Ui) -> String {
    let mut text = String::from("\nNo changes made. Choose a number:\n");
    for (index, action) in actions.iter().enumerate() {
        let prefix = format!("  {}  ", index + 1);
        let label = action.label();
        if prefix.len() + label.len() > ui.width()
            && let Some(start) = label.find('(')
        {
            let (title, warning) = label.split_at(start);
            let _ = writeln!(text, "{prefix}{}", title.trim_end());
            let _ = writeln!(text, "{}", ui.wrap(warning, prefix.len()));
        } else {
            let _ = writeln!(
                text,
                "{prefix}{}",
                ui.wrap(label, prefix.len()).trim_start()
            );
        }
    }
    text.push_str("Press Enter to exit: ");
    text
}

/// Parse a reply. Only a listed number or an exact alias of a listed action
/// selects it. Anything else, including an empty line, selects nothing.
pub(crate) fn parse(reply: &str, actions: &[Action]) -> Option<Action> {
    let reply = reply.trim().to_ascii_lowercase();
    if let Ok(number) = reply.parse::<usize>() {
        return number.checked_sub(1).and_then(|i| actions.get(i)).copied();
    }
    actions
        .iter()
        .copied()
        .find(|action| action.aliases().contains(&reply.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_applicable_actions_are_listed() {
        assert_eq!(
            actions(true, true),
            [
                Action::Tidy,
                Action::Plan,
                Action::QuickClean,
                Action::Details,
                Action::ThoroughClean
            ]
        );
        assert_eq!(actions(true, false), [Action::Plan, Action::Details]);
        assert_eq!(
            actions(false, true),
            [Action::QuickClean, Action::Details, Action::ThoroughClean]
        );
        assert_eq!(actions(false, false), [Action::Details]);
    }

    #[test]
    fn the_menu_is_numbered_and_labels_thorough_cleanup_as_advanced() {
        let text = render(
            &actions(true, true),
            &crate::ui::Ui::render(false, false, 88),
        );
        assert!(text.starts_with("\nNo changes made."));
        assert!(text.contains("  1  Review everyday cleanup and privacy fixes together"));
        assert!(text.contains("  3  Preview everyday cleanup (no administrator needed)"));
        assert!(
            text.contains("  5  Advanced: thorough cleanup (permanent, may ask for administrator)")
        );
        assert!(text.ends_with("Press Enter to exit: "));
    }

    #[test]
    fn narrow_menus_keep_each_warning_with_its_number_and_action() {
        for width in 40..=88 {
            let ui = crate::ui::Ui::render(false, false, width);
            for (drift, journal) in [(true, true), (true, false), (false, true), (false, false)] {
                let choices = actions(drift, journal);
                let text = render(&choices, &ui);
                assert!(text.lines().all(|line| line.len() <= width));
                if width == 40 && journal {
                    assert!(
                        text.contains("Preview everyday cleanup\n     (no administrator needed)")
                    );
                    assert!(text.contains("Advanced: thorough cleanup\n     (permanent,"));
                }
                let mut lines = text.lines().filter(|s| s.starts_with("  ")).peekable();
                for (i, action) in choices.iter().enumerate() {
                    let n = (i + 1).to_string();
                    let first = lines.next().unwrap();
                    let mut label = first.strip_prefix(&format!("  {n}  ")).unwrap().to_owned();
                    while let Some(rest) = lines.next_if(|s| s.starts_with("     ")) {
                        label.push(' ');
                        label.push_str(&rest[5..]);
                    }
                    assert_eq!(label, action.label());
                    assert_eq!(parse(&n, &choices), Some(*action));
                }
                assert!(lines.next().is_none());
                assert!(text.ends_with("Press Enter to exit: "));
            }
        }
    }

    #[test]
    fn empty_unknown_or_ambiguous_replies_select_nothing() {
        let all = actions(true, true);
        for reply in [
            "",
            "\n",
            "q",
            "quit",
            "0",
            "6",
            "-1",
            "clean",
            "purge",
            "y",
            "yes",
            "apply",
            "1 2",
            "both please",
        ] {
            assert_eq!(parse(reply, &all), None, "{reply:?}");
        }
        assert_eq!(parse(" 3\n", &all), Some(Action::QuickClean));
        assert_eq!(parse("5", &all), Some(Action::ThoroughClean));
        assert_eq!(parse("C", &all), Some(Action::QuickClean));
        assert_eq!(parse("b", &all), Some(Action::Tidy));
    }

    #[test]
    fn hidden_actions_cannot_be_reached_by_alias_or_number() {
        let read_only = actions(true, false);
        for reply in ["b", "c", "t", "thorough", "3", "4"] {
            assert_eq!(parse(reply, &read_only), None, "{reply:?}");
        }
        assert_eq!(parse("1", &read_only), Some(Action::Plan));
        let clean = actions(false, true);
        assert_eq!(parse("d", &clean), None);
        assert_eq!(parse("1", &clean), Some(Action::QuickClean));
    }
}
