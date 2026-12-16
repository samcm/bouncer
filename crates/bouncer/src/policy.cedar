permit (principal is Client, action == Action::"ask", resource is Agent)
when { principal.enabled };

forbid (
  principal is Client,
  action in [Action::"receive", Action::"requestConsent"],
  resource is Answer
)
unless {
  principal.enabled &&
  resource.recipient == principal &&
  resource.chars > 0 &&
  resource.chars <= context.maxChars
};

permit (principal is Client, action == Action::"receive", resource is Answer)
when { principal.review == "flagged" && !resource.flagged };

permit (principal is Client, action == Action::"receive", resource is Answer)
when { context.approved };

permit (principal is Client, action == Action::"receive", resource is Answer)
when { context.granted && ["flagged", "ask_unless_covered"].contains(principal.review) };

permit (principal is Client, action == Action::"requestConsent", resource is Answer)
when {
  ["always", "ask_unless_covered"].contains(principal.review) || resource.flagged
};

permit (principal is Client, action == Action::"holdStanding", resource is Source)
when {
  principal.enabled &&
  ["flagged", "ask_unless_covered"].contains(principal.review) &&
  context.fields > 0
};
