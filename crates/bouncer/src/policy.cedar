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
when { principal.review != "always" && !resource.flagged };

permit (principal is Client, action == Action::"receive", resource is Answer)
when { context.approved && principal.review != "never" };

permit (principal is Client, action == Action::"receive", resource is Answer)
when { context.granted && principal.review == "flagged" };

permit (principal is Client, action == Action::"requestConsent", resource is Answer)
when {
  principal.review == "always" ||
  (principal.review == "flagged" && resource.flagged)
};

permit (principal is Client, action == Action::"holdStanding", resource is Source)
when { principal.enabled && principal.review == "flagged" && context.fields > 0 };
