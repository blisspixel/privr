//! Generate the offline Unix manual from the same command tree as --help.
#![forbid(unsafe_code)]

use clap::CommandFactory;
use privr::Cli;

fn literal(page: &mut String, help: &str) {
    page.push_str(".nf\n");
    for line in help.lines() {
        // Disable request interpretation and escape literal roff syntax.
        page.push_str("\\&");
        page.push_str(&line.replace('\\', "\\e").replace('-', "\\-"));
        page.push('\n');
    }
    page.push_str(".fi\n");
}

fn manual() -> String {
    let mut command = Cli::command().disable_colored_help(true).term_width(76);
    command.build();
    let mut page = format!(
        ".TH PRIVR 1 \"\" \"privr {}\" \"User Commands\"\n.SH NAME\nprivr \\- review privacy settings and remove disposable files\n.SH OVERVIEW\n",
        env!("CARGO_PKG_VERSION")
    );
    literal(&mut page, &command.render_long_help().to_string());
    page.push_str(".SH SAFETY\nUse privr tidy \\-\\-preview for a read-only estimate. Cleanup permanently removes files. Undo applies only to settings. The combined tidy review offers settings undo for up to five minutes before exit.\n.SH COMMANDS\n");
    for sub in command.get_subcommands_mut() {
        if sub.is_hide_set() || sub.get_name() == "help" {
            continue;
        }
        page.push_str(".SS ");
        page.push_str(sub.get_name());
        page.push('\n');
        literal(&mut page, &sub.render_long_help().to_string());
    }
    page
}

fn main() {
    print!("{}", manual());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_has_every_user_command_without_private_flags_or_control_sequences() {
        let page = manual();
        for sub in Cli::command()
            .get_subcommands()
            .filter(|c| !c.is_hide_set() && c.get_name() != "help")
        {
            assert!(page.contains(&format!(".SS {}\n", sub.get_name())));
        }
        assert!(page.contains("privr tidy"));
        assert!(page.contains("\\-\\-preview"));
        assert!(!page.contains('\x1b'));
        for arg in Cli::command()
            .get_subcommands()
            .flat_map(|sub| sub.get_arguments())
            .filter(|a| a.is_hide_set())
        {
            if let Some(name) = arg.get_long() {
                assert!(!page.contains(&format!("\\-\\-{}", name.replace('-', "\\-"))));
            }
        }
        let mut text = String::new();
        literal(&mut text, ".br\n'break\n\\fI");
        assert_eq!(text, ".nf\n\\&.br\n\\&'break\n\\&\\efI\n.fi\n");
    }
}
