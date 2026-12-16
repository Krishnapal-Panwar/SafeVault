// Tests/TestInputValidation.cs
using NUnit.Framework;
using SafeVault.Api.Data;
using SafeVault.Api.Services;

namespace SafeVault.Tests;

[TestFixture]
public class TestInputValidation
{
    [TestCase("admin' OR '1'='1")]
    [TestCase("admin'; DROP TABLE Users; --")]
    [TestCase("1' UNION SELECT UserID, Username, Email FROM Users --")]
    [TestCase("admin\" OR 1=1 #")]
    public void TestForSQLInjection_RejectsMaliciousUsernames(string maliciousPayload)
    {
        // Act
        bool isValid = InputSanitizer.IsValidUsername(maliciousPayload);

        // Assert
        Assert.That(isValid, Is.False, $"SQL injection payload should be rejected: {maliciousPayload}");
    }

    [TestCase("admin' OR '1'='1")]
    [TestCase("'; DROP TABLE Users; --")]
    public void TestForSQLInjection_RepositoryBlocksInvalidInputBeforeQuery(string maliciousPayload)
    {
        // Arrange (dummy connection string; validation blocks execution before any DB connection opens)
        var repo = new UserRepository("Server=localhost;Database=safevault;User=test;Password=test;");

        // Act & Assert
      Assert.ThrowsAsync<ArgumentException>(async () =>
        await repo.CreateUserAsync(maliciousPayload, "user@example.com", "$2a$12$dummyhashvalueforvalidationtest", "user", CancellationToken.None));
    }

    [TestCase("<script>alert('XSS')</script>")]
    [TestCase("<img src=x onerror=alert('XSS')>")]
    [TestCase("<svg/onload=alert(1)>")]
    [TestCase("javascript:alert(document.cookie)")]
    public void TestForXSS_DetectsAndNeutralizesScriptPayloads(string xssPayload)
    {
        // 1. Validation detects XSS vector and rejects it for username/email
        Assert.That(InputSanitizer.IsValidUsername(xssPayload), Is.False);
        Assert.That(InputSanitizer.IsValidEmail(xssPayload), Is.False);
        Assert.That(InputSanitizer.ContainsXssPayload(xssPayload), Is.True);

        // 2. HTML output encoding neutralizes executable tags into harmless entities
        string encoded = InputSanitizer.SanitizeForHtmlOutput(xssPayload);
        Assert.That(encoded, Does.Not.Contain("<script>"));
        Assert.That(encoded, Does.Not.Contain("<img"));
        Assert.That(encoded, Does.Not.Contain("<svg"));
    }

    [Test]
    public void TestValidInputs_PassValidation()
    {
        Assert.That(InputSanitizer.IsValidUsername("john_doe_42"), Is.True);
        Assert.That(InputSanitizer.IsValidEmail("john.doe@example.com"), Is.True);
        Assert.That(InputSanitizer.ContainsXssPayload("john_doe_42"), Is.False);
    }
}