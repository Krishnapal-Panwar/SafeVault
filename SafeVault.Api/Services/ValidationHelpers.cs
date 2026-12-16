using System.ComponentModel.DataAnnotations;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;

namespace SafeVault.Api.Services;

public sealed class UserSubmissionModel
{
    [Required(ErrorMessage = "Username is required.")]
    [StringLength(50, MinimumLength = 3, ErrorMessage = "Username must be between 3 and 50 characters.")]
    [RegularExpression(@"^[a-zA-Z0-9_]+$", ErrorMessage = "Username contains invalid characters.")]
    public string Username { get; set; } = string.Empty;

    [Required(ErrorMessage = "Email is required.")]
    [EmailAddress(ErrorMessage = "Invalid email address format.")]
    [StringLength(100, ErrorMessage = "Email must not exceed 100 characters.")]
    public string Email { get; set; } = string.Empty;
}

public static partial class InputSanitizer
{
    [GeneratedRegex(@"^[a-zA-Z0-9_]{3,50}$")]
    private static partial Regex ValidUsernameRegex();

    [GeneratedRegex(@"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]")]
    private static partial Regex ControlCharRegex();

    [GeneratedRegex(@"<\s*script\b|javascript\s*:|on\w+\s*=|<\s*iframe\b|<\s*svg\b|<\s*img\b", RegexOptions.IgnoreCase)]
    private static partial Regex DangerousHtmlPatternRegex();

    [GeneratedRegex(@"<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>", RegexOptions.IgnoreCase)]
    private static partial Regex ScriptTagRegex();

    public static bool IsValidUsername(string? username) =>
        !string.IsNullOrWhiteSpace(username) && ValidUsernameRegex().IsMatch(username);

    public static bool IsValidEmail(string? email) =>
        !string.IsNullOrWhiteSpace(email) && email.Length <= 100 && new EmailAddressAttribute().IsValid(email);

    /// <summary>
    /// Strips dangerous control characters and rejects active XSS vectors in user-generated text.
    /// </summary>
    public static string SanitizeUserContent(string? rawInput, int maxLength = 500)
    {
        if (string.IsNullOrWhiteSpace(rawInput))
            return string.Empty;

        string cleaned = ControlCharRegex().Replace(rawInput.Trim(), string.Empty);

        if (cleaned.Length > maxLength)
            cleaned = cleaned[..maxLength];

        if (DangerousHtmlPatternRegex().IsMatch(cleaned))
            throw new ArgumentException("Input contains disallowed HTML or script content.", nameof(rawInput));

        return cleaned;
    }

    /// <summary>
    /// Escapes untrusted text into HTML entities before rendering in any HTML response.
    /// </summary>
    public static string EscapeForHtml(string? input) =>
        string.IsNullOrEmpty(input) ? string.Empty : HtmlEncoder.Default.Encode(input);

    /// <summary>
    /// Escapes SQL LIKE wildcards (%, _, \) so user search terms match literally.
    /// </summary>
    public static string EscapeSqlLikePattern(string term) =>
        term.Replace(@"\", @"\\").Replace("%", @"\%").Replace("_", @"\_");

    /// <summary>
    /// Encodes untrusted strings into safe HTML entities to prevent Cross-Site Scripting (XSS).
    /// </summary>
    public static string SanitizeForHtmlOutput(string? input)
    {
        if (string.IsNullOrEmpty(input))
            return string.Empty;

        return HtmlEncoder.Default.Encode(input.Trim());
    }

    /// <summary>
    /// Rejects inputs containing raw HTML/script injection vectors.
    /// </summary>
    public static bool ContainsXssPayload(string? input)
    {
        if (string.IsNullOrEmpty(input))
            return false;

        return ScriptTagRegex().IsMatch(input)
               || input.Contains('<')
               || input.Contains('>')
               || input.Contains("javascript:", StringComparison.OrdinalIgnoreCase)
               || input.Contains("onerror=", StringComparison.OrdinalIgnoreCase)
               || input.Contains("onload=", StringComparison.OrdinalIgnoreCase);
    }
}