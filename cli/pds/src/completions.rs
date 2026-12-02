use crate::command_table::{fish_names, option_names, COMPLETION_VALUES};

pub fn fish() -> String {
    let mut output = String::new();
    output.push_str(&format!(
        "complete -c neco-atproto-pds-cli -n '__fish_use_subcommand' -a '{}'\n",
        fish_names().collect::<Vec<_>>().join(" ")
    ));
    output.push_str("complete -c neco-atproto-pds-cli -n '__fish_seen_subcommand_from serve' -l port -r -d 'listen port'\n");
    output.push_str("complete -c neco-atproto-pds-cli -n '__fish_seen_subcommand_from serve' -l data-dir -r -d 'file storage path'\n");
    output.push_str("complete -c neco-atproto-pds-cli -n '__fish_seen_subcommand_from serve' -l memory -d 'use process-only memory storage'\n");
    output.push_str("complete -c neco-atproto-pds-cli -n '__fish_seen_subcommand_from serve' -s v -l verbose -d 'show read-only diagnostic details'\n");
    output.push_str("complete -c neco-atproto-pds-cli -n '__fish_seen_subcommand_from create-account' -l handle -r -d 'account handle'\n");
    output.push_str("complete -c neco-atproto-pds-cli -n '__fish_seen_subcommand_from create-account' -l host -r -d 'PDS host URL'\n");
    output.push_str(
        "complete -c neco-atproto-pds-cli -n '__fish_seen_subcommand_from completions' -a 'fish'\n",
    );
    for option in option_names() {
        output.push_str(&format!("# option: {option}\n"));
    }
    for value in COMPLETION_VALUES {
        output.push_str(&format!("# value: {value}\n"));
    }
    output
}
