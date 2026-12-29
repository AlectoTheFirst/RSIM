# Writing for rsim

Describe the current behaviour. Keep plans, rejected options and internal design decisions out of public files, issues and pull requests. Replace obsolete descriptions when the behaviour changes. A message about a running system can describe a change in state.

## Plain language

Apply these rules to documentation, product text, API and MCP descriptions, CLI help, errors, engine reasons, evidence, comments, test names, commits and reviews.

| Rule | Example |
|---|---|
| Give the fact needed to act. Omit explanations of purpose and justifications that add nothing. | “The cap applies to each user.” |
| Describe the result directly. Avoid comparisons with an earlier design and paired contrasts. | “The snapshot lacks the routing table.” |
| State a known value precisely. Avoid hedging and vague amounts. | “Collection failed on 3 devices.” |
| Identify what the evidence leaves unresolved. | “The snapshot lacks the next hop for 192.0.2.0/24.” |
| Use literal verbs. Avoid metaphors, riddles and stacked qualifiers. | “The filter applies to inbound traffic.” |
| Name the field or operation. Avoid references to the text itself. | “The parameter `detail` holds the reason.” |
| Write complete sentences with articles. Give one fact per sentence. | “The peer refused the route request.” |

Omit sales claims, chat phrases, direct addresses to the reader and narration of visible actions. Avoid rhetorical questions, groups of three for rhythm and fragments for effect. Do not join clauses with colons or semicolons or introduce an explanation with a colon.

Use plain punctuation. Omit emoji, decorative glyphs, em dashes, exclamation marks and bold in running text. Avoid separate headings and tables for two items.

## Product text

Use sentence case and present tense. Apply these rules to visible text and accessible names, including column headings, placeholders, options, titles, empty states and `aria-label` values.

- Use the bare name for a heading or column. Examples include “Network functions”, “Forwarding table” and “Next hops”. Put units in the `unit` field. Omit formats, qualifiers and second parts after commas or colons.
- Name a state in a few words, such as “no reply” or “no device group”. Name the action on a button, such as “Add credential” or “Delete core-01”.
- Use short phrases without a full stop for labels, hints, notes and descriptions. Limit a `title` to one short phrase.
- Show a full value. Avoid “varies”, “mixed” and truncation with an ellipsis. Use the hatch with “not available” for missing information and “not known” for a value the twin cannot determine.
- Hide controls that have no action for the record. Omit explanations of sections and of absent or disabled controls. Omit key hints, tips, onboarding text and legends that explain the controls.
- Omit repeated information and counts or summary boxes that require no action.

## Documentation and code

Start with the command, result or requirement. Omit introductions that repeat the headings, closing summaries and unsolicited next steps. Keep examples consistent with the command or test that produces the result.

Keep comments and docstrings for constraints such as bounds, order and data formats. Omit descriptions of obvious operations. Name a test for the case and expected result.

## Commits and reviews

Name the change in the commit subject. A pull request lists changes and checks. Distinguish observed results from checks that remain pending. Review each changed string in its surrounding text before submitting.
