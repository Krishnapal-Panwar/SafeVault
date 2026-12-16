using System.Collections.Concurrent;
using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using NUnit.Framework;
using SafeVault.Api.Data;
using SafeVault.Api.Services;

namespace SafeVault.Tests;

[TestFixture]
public class TestAuthAndRbac
{
    private WebApplicationFactory<Program> _factory = null!;
    private InMemoryUserRepository _fakeRepo = null!;

    [SetUp]
    public void SetUp()
    {
        _fakeRepo = new InMemoryUserRepository();
        _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.ConfigureTestServices(services =>
            {
                services.AddSingleton<IUserRepository>(_fakeRepo);
            });
        });
    }

    [TearDown]
    public void TearDown()
    {
        _factory.Dispose();
    }

    [Test]
    public void BcryptPasswordHashing_VerifiesCorrectPasswordAndRejectsInvalid()
    {
        var authService = new AuthService();
        string hash = authService.HashPassword("SecurePass#2026");

        Assert.That(hash, Does.StartWith("$2"));
        Assert.That(authService.VerifyPassword("SecurePass#2026", hash), Is.True);
        Assert.That(authService.VerifyPassword("WrongPassword", hash), Is.False);
    }

    [Test]
    public async Task Login_WithInvalidCredentials_Returns401Unauthorized()
    {
        using var client = _factory.CreateClient();

        // Register valid user
        await client.PostAsync("/register", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = "valid_user",
            ["email"] = "user@safevault.local",
            ["password"] = "CorrectHorseBattery1!",
            ["role"] = "user"
        }));

        // Attempt login with wrong password
        var wrongPassResponse = await client.PostAsync("/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = "valid_user",
            ["password"] = "WrongPassword123!"
        }));

        // Attempt login with SQL injection string
        var sqliResponse = await client.PostAsync("/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = "valid_user' OR '1'='1",
            ["password"] = "anything"
        }));

        Assert.That(wrongPassResponse.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        Assert.That(sqliResponse.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task UnauthenticatedRequest_ToProtectedRoutes_Returns401Unauthorized()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        var profileRes = await client.GetAsync("/user/profile");
        var adminRes = await client.GetAsync("/admin/dashboard");

        Assert.That(profileRes.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        Assert.That(adminRes.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task StandardUserRole_CanAccessProfile_ButBlockedFromAdminDashboardWith403()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            HandleCookies = true
        });

        // 1. Register and log in as standard "user"
        await client.PostAsync("/register", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = "regular_user",
            ["email"] = "regular@safevault.local",
            ["password"] = "UserPassword123!",
            ["role"] = "user"
        }));

        var loginRes = await client.PostAsync("/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = "regular_user",
            ["password"] = "UserPassword123!"
        }));
        Assert.That(loginRes.StatusCode, Is.EqualTo(HttpStatusCode.OK));

        // 2. Allowed on /user/profile
        var profileRes = await client.GetAsync("/user/profile");
        Assert.That(profileRes.StatusCode, Is.EqualTo(HttpStatusCode.OK));

        // 3. Forbidden on /admin/dashboard
        var adminRes = await client.GetAsync("/admin/dashboard");
        Assert.That(adminRes.StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
    }

    [Test]
    public async Task AdminRole_CanAccessAdminDashboard_Returns200Ok()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            HandleCookies = true
        });

        // 1. Register and log in as "admin"
        await client.PostAsync("/register", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = "vault_admin",
            ["email"] = "admin@safevault.local",
            ["password"] = "AdminPassword123!",
            ["role"] = "admin"
        }));

        var loginRes = await client.PostAsync("/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = "vault_admin",
            ["password"] = "AdminPassword123!"
        }));
        Assert.That(loginRes.StatusCode, Is.EqualTo(HttpStatusCode.OK));

        // 2. Allowed on /admin/dashboard
        var adminRes = await client.GetAsync("/admin/dashboard");
        string content = await adminRes.Content.ReadAsStringAsync();

        Assert.That(adminRes.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(content, Does.Contain("Welcome to the Admin Dashboard, vault_admin"));
    }

    private sealed class InMemoryUserRepository : IUserRepository
    {
        private readonly ConcurrentDictionary<string, UserDto> _users = new(StringComparer.OrdinalIgnoreCase);
        private int _nextId;

        public Task<int> CreateUserAsync(string username, string email, string passwordHash, string role = "user", CancellationToken ct = default)
        {
            int id = Interlocked.Increment(ref _nextId);
            var user = new UserDto(id, username, email, passwordHash, role);
            _users[username] = user;
            return Task.FromResult(id);
        }

        public Task<UserDto?> GetUserByUsernameAsync(string username, CancellationToken ct = default)
        {
            _users.TryGetValue(username, out var user);
            return Task.FromResult(user);
        }
    }
}