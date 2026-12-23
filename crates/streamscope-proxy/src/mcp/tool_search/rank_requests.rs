//! The ranking judged on requests as models word them, over the tools of ten
//! kinds of server a workspace connects together. A change to the ranking keeps
//! both floors; a request it gets wrong is added here, not tuned for alone.

use super::rank::{ToolText, rank};

const TOOLS: &[(&str, &str, &str)] = &[
    ("GitHub", "create_issue", "Create a new issue in a GitHub repository"),
    ("GitHub", "get_issue", "Get details of a specific issue in a GitHub repository"),
    ("GitHub", "add_issue_comment", "Add a comment to an existing issue"),
    ("GitHub", "search_code", "Search for code across GitHub repositories"),
    ("GitHub", "search_issues", "Search for issues and pull requests across GitHub repositories"),
    ("GitHub", "create_pull_request", "Create a new pull request in a GitHub repository"),
    ("GitHub", "list_pull_requests", "List and filter repository pull requests"),
    ("GitHub", "merge_pull_request", "Merge a pull request"),
    ("GitHub", "get_pull_request_files", "Get the list of files changed in a pull request"),
    ("GitHub", "get_file_contents", "Get the contents of a file or directory from a GitHub repository"),
    ("GitHub", "create_branch", "Create a new branch in a GitHub repository"),
    ("GitHub", "list_commits", "Get list of commits of a branch in a GitHub repository"),
    ("GitHub", "fork_repository", "Fork a GitHub repository to your account or specified organization"),
    ("GitHub", "push_files", "Push multiple files to a GitHub repository in a single commit"),
    ("Slack", "slack_list_channels", "List public channels in the workspace with pagination"),
    ("Slack", "slack_post_message", "Post a new message to a Slack channel"),
    ("Slack", "slack_reply_to_thread", "Reply to a specific message thread in Slack"),
    ("Slack", "slack_add_reaction", "Add a reaction emoji to a message"),
    ("Slack", "slack_get_channel_history", "Get recent messages from a channel"),
    ("Slack", "slack_get_users", "Get a list of all users in the workspace with their basic profile information"),
    ("Jira", "createJiraIssue", "Create a new Jira issue in a given project with a given issue type"),
    ("Jira", "getJiraIssue", "Get a Jira issue by issue id or key"),
    ("Jira", "editJiraIssue", "Update an existing Jira issue"),
    ("Jira", "searchJiraIssuesUsingJql", "Search Jira issues using Jira Query Language (JQL)"),
    ("Jira", "transitionJiraIssue", "Transition an existing Jira issue to a new status"),
    ("Jira", "addWorklogToJiraIssue", "Add time spent to an existing Jira issue"),
    ("Confluence", "getConfluencePage", "Get a page's content by its id"),
    ("Confluence", "createConfluencePage", "Create a new page in Confluence"),
    ("Confluence", "updateConfluencePage", "Update an existing Confluence page"),
    ("Confluence", "searchConfluenceUsingCql", "Search content in Confluence using Confluence Query Language (CQL)"),
    ("Notion", "notion-search", "Search the user's Notion workspace and connected sources"),
    ("Notion", "notion-create-pages", "Creates one or more Notion pages with specified properties and content"),
    ("Notion", "notion-move-pages", "Move one or more Notion pages or databases to a new parent"),
    ("Notion", "notion-duplicate-page", "Duplicate a Notion page"),
    ("Postgres", "query", "Run a read-only SQL query"),
    ("Postgres", "list_tables", "List the tables of a schema"),
    ("Postgres", "describe_table", "Show the columns, types and constraints of a table"),
    ("Postgres", "explain_query", "Explain the execution plan of a SQL query and its cost"),
    ("Postgres", "get_top_queries", "Report the slowest queries by total execution time"),
    ("Sentry", "search_issues", "Search grouped errors and problems in Sentry"),
    ("Sentry", "get_issue_details", "Get the stacktrace and details of a Sentry issue"),
    ("Sentry", "search_events", "Search individual error events, logs and spans"),
    ("Sentry", "find_releases", "Find releases in Sentry"),
    ("Sentry", "create_project", "Create a new project in Sentry"),
    ("Stripe", "create_customer", "Create a new customer in Stripe"),
    ("Stripe", "list_customers", "Fetch a list of customers from Stripe"),
    ("Stripe", "create_invoice", "Create a new invoice"),
    ("Stripe", "list_invoices", "Fetch a list of invoices"),
    ("Stripe", "finalize_invoice", "Finalize a draft invoice"),
    ("Stripe", "create_refund", "Refund a payment intent"),
    ("Stripe", "cancel_subscription", "Cancel a subscription"),
    ("Stripe", "list_subscriptions", "List the subscriptions of a customer"),
    ("Stripe", "retrieve_balance", "Retrieve the account balance"),
    ("Stripe", "create_payment_link", "Create a payment link"),
    ("Google Calendar", "list_events", "List events in a calendar between two dates"),
    ("Google Calendar", "create_event", "Create an event in a calendar, with attendees"),
    ("Google Calendar", "update_event", "Update an existing event"),
    ("Google Calendar", "delete_event", "Delete an event"),
    ("Google Calendar", "find_free_time", "Find free slots common to several people"),
    ("Google Calendar", "respond_to_event", "Accept or decline an invitation"),
    ("Google Drive", "search_files", "Search files in Google Drive"),
    ("Google Drive", "read_file_content", "Read the text of a file in Google Drive"),
    ("Google Drive", "create_file", "Upload or create a file in Google Drive"),
    ("Google Drive", "get_file_permissions", "List who a file is shared with"),
    ("Google Drive", "copy_file", "Copy a file"),
    ("Kubernetes", "pods_list", "List all the Kubernetes pods in the current cluster"),
    ("Kubernetes", "pods_log", "Get the logs of a Kubernetes pod"),
    ("Kubernetes", "pods_exec", "Execute a command in a Kubernetes pod"),
    ("Kubernetes", "pods_delete", "Delete a Kubernetes pod"),
    ("Kubernetes", "resources_create_or_update", "Create or update a Kubernetes resource from YAML or JSON"),
    ("Kubernetes", "resources_scale", "Get or update the scale of a deployment"),
    ("Kubernetes", "events_list", "List Kubernetes events, warnings and errors for debugging"),
    ("Kubernetes", "nodes_top", "List the CPU and memory consumption of the nodes"),
    ("Kubernetes", "helm_install", "Install a Helm chart"),
    ("Kubernetes", "helm_uninstall", "Uninstall a Helm release"),
];

/// A request and every tool that is a right answer to it.
const REQUESTS: &[(&str, &[&str])] = &[
    ("create an issue on github", &["create_issue"]),
    ("open a bug report in the repo", &["create_issue"]),
    ("comment on a github issue", &["add_issue_comment"]),
    ("find where a function is used in our code", &["search_code"]),
    ("open a PR", &["create_pull_request"]),
    ("which pull requests are waiting for review", &["list_pull_requests", "search_issues"]),
    ("merge the PR", &["merge_pull_request"]),
    ("files changed in a pull request", &["get_pull_request_files"]),
    ("read the README of a repository", &["get_file_contents"]),
    ("make a new branch", &["create_branch"]),
    ("recent commits on main", &["list_commits"]),
    ("fork a repo", &["fork_repository"]),
    ("commit several files", &["push_files"]),
    ("send a message to a slack channel", &["slack_post_message"]),
    ("tell the team on slack", &["slack_post_message", "slack_reply_to_thread"]),
    ("reply in a slack thread", &["slack_reply_to_thread"]),
    ("read the last messages of a channel", &["slack_get_channel_history"]),
    ("list slack channels", &["slack_list_channels"]),
    ("react with a thumbs up emoji", &["slack_add_reaction"]),
    ("who is in the slack workspace", &["slack_get_users"]),
    ("create a jira ticket", &["createJiraIssue"]),
    ("move a jira ticket to done", &["transitionJiraIssue", "editJiraIssue"]),
    ("change the status of a ticket", &["transitionJiraIssue", "editJiraIssue"]),
    ("log time on a jira issue", &["addWorklogToJiraIssue"]),
    ("find my open jira issues", &["searchJiraIssuesUsingJql"]),
    ("read a confluence page", &["getConfluencePage"]),
    ("search the wiki for onboarding", &["searchConfluenceUsingCql", "notion-search"]),
    ("write a new confluence page", &["createConfluencePage"]),
    ("search in notion", &["notion-search"]),
    ("copy a notion page", &["notion-duplicate-page"]),
    ("add a page to notion", &["notion-create-pages"]),
    ("run a SQL query", &["query"]),
    ("what tables are in the database", &["list_tables"]),
    ("show the columns of a table", &["describe_table"]),
    ("why is this query slow", &["explain_query", "get_top_queries"]),
    ("slowest queries", &["get_top_queries"]),
    ("get the stack trace of an error", &["get_issue_details"]),
    ("find errors in production in sentry", &["search_issues", "search_events"]),
    ("which release is deployed in sentry", &["find_releases"]),
    ("add a customer in stripe", &["create_customer"]),
    ("list unpaid invoices", &["list_invoices"]),
    ("bill a customer", &["create_invoice"]),
    ("refund a payment", &["create_refund"]),
    ("stop a customer's subscription", &["cancel_subscription", "list_subscriptions"]),
    ("how much money is in the stripe account", &["retrieve_balance"]),
    ("payment link", &["create_payment_link"]),
    ("what meetings do I have today", &["list_events"]),
    ("schedule a meeting with Dana", &["create_event"]),
    ("move my meeting to 3pm", &["update_event"]),
    ("cancel a meeting", &["delete_event"]),
    ("when are we both free", &["find_free_time"]),
    ("decline an invitation", &["respond_to_event"]),
    ("find a document in drive", &["search_files"]),
    ("read a google drive document", &["read_file_content"]),
    ("who can see this file", &["get_file_permissions"]),
    ("upload a file to drive", &["create_file"]),
    ("list the pods", &["pods_list"]),
    ("logs of a pod", &["pods_log"]),
    ("run a command inside a container pod", &["pods_exec"]),
    ("restart a pod by deleting it", &["pods_delete"]),
    ("scale a deployment to 3 replicas", &["resources_scale"]),
    ("apply a yaml manifest", &["resources_create_or_update"]),
    ("memory usage of the cluster nodes", &["nodes_top"]),
    ("show open PRs", &["list_pull_requests"]),
    ("list the branches", &["create_branch", "list_commits"]),
    ("find my 3pm meeting and cancel it", &["delete_event"]),
    ("install a helm chart", &["helm_install"]),
    ("créer un ticket jira", &["createJiraIssue"]),
    ("envoyer un message slack", &["slack_post_message"]),
    ("lister les factures", &["list_invoices"]),
    ("chercher un fichier dans drive", &["search_files"]),
];

#[test]
fn requests_find_their_tool() {
    const SHOWN: usize = 8;
    let tools: Vec<ToolText<'_>> = TOOLS
        .iter()
        .map(|(server, name, description)| ToolText { server, name, description, ..Default::default() })
        .collect();
    let mut shown = 0;
    let mut reciprocal = 0.0;
    let mut missed = Vec::new();
    for (request, right) in REQUESTS {
        let ranked = rank(request, &tools, SHOWN);
        match ranked.iter().position(|i| right.contains(&tools[*i].name)) {
            Some(place) => {
                shown += 1;
                reciprocal += 1.0 / (place + 1) as f64;
                if place > 2 {
                    missed.push(format!("{request}: place {}", place + 1));
                }
            }
            None => missed.push(format!("{request}: not shown")),
        }
    }
    let count = REQUESTS.len() as f64;
    let (recall, rank) = (f64::from(shown) / count, reciprocal / count);
    assert!(recall >= 0.95 && rank >= 0.80, "shown {recall:.3}, mean reciprocal rank {rank:.3}\n{}", missed.join("\n"));
}

/// The read-only tools of GitHub's own MCP server. Its list of repositories is a
/// search, which a person asks for in other words.
pub(super) const GITHUB: &[(&str, &str)] = &[
    ("get_commit", "Get details for a commit from a GitHub repository"),
    ("get_file_contents", "Get the contents of a file or directory from a GitHub repository"),
    ("get_label", "Get a specific label from a repository"),
    ("get_latest_release", "Get the latest release in a GitHub repository"),
    ("get_me", "Get details of the authenticated GitHub user"),
    ("get_release_by_tag", "Get a specific release by its tag name in a GitHub repository"),
    ("get_tag", "Get details about a specific git tag in a GitHub repository"),
    ("get_team_members", "Get member usernames of a specific team in an organization"),
    ("get_teams", "Get details of the teams the user is a member of"),
    ("issue_read", "Get information about a specific issue in a GitHub repository"),
    ("list_branches", "List branches in a GitHub repository"),
    ("list_commits", "Get list of commits of a branch in a GitHub repository"),
    ("list_issue_fields", "List issue fields for a repository or organization"),
    ("list_issue_types", "List supported issue types for a repository or its owner organization"),
    ("list_issues", "List issues in a GitHub repository"),
    ("list_pull_requests", "List pull requests in a GitHub repository"),
    ("list_releases", "List releases in a GitHub repository"),
    ("list_repository_collaborators", "List collaborators of a GitHub repository"),
    ("list_tags", "List git tags in a GitHub repository"),
    ("pull_request_read", "Get information on a specific pull request in GitHub repository"),
    ("run_secret_scanning", "Scan files, content, or recent changes for secrets such as API keys, passwords, tokens, and credentials"),
    ("search_code", "Fast and precise code search across ALL GitHub repositories using GitHub's native search engine"),
    ("search_commits", "Search for commits across GitHub repositories using GitHub's commit search syntax"),
    ("search_issues", "Search issues using natural-language semantic matching"),
    ("search_pull_requests", "Search for pull requests in GitHub repositories using issues search syntax already scoped to is:pr"),
    ("search_repositories", "Find GitHub repositories by name, description, readme, topics, or other metadata"),
    ("search_users", "Find GitHub users by username, real name, or other profile information"),
    ("ui_get", "Fetch UI data for MCP Apps (labels, assignees, milestones, issue types, branches, issue fields, reviewers)"),
];

#[test]
fn a_list_is_found_where_the_server_has_a_search() {
    let tools: Vec<ToolText<'_>> = GITHUB
        .iter()
        .map(|(name, description)| ToolText { server: "github GitHub", name, description, ..Default::default() })
        .chain(TOOLS.iter().filter(|t| t.0 != "GitHub").map(|(server, name, description)| ToolText {
            server,
            name,
            description,
            ..Default::default()
        }))
        .collect();
    for (request, most) in [
        ("search repositories", 1),
        ("find a github repo", 1),
        ("list my repositories", 3),
        ("github list all repo", 8),
        ("github list me all repo", 8),
    ] {
        let place = rank(request, &tools, tools.len()).iter().position(|i| tools[*i].name == "search_repositories");
        assert!(place.is_some_and(|p| p < most), "{request}: {place:?}");
    }
}
