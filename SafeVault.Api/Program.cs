using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;
using SafeVault.Api.Data;
using SafeVault.Api.Services;

var builder = WebApplication.CreateBuilder(args);

string connectionString = builder.Configuration.GetConnectionString("DefaultConnection")
    ?? "Server=localhost;Database=myDatabase;User=root;Password=mypassword;";

builder.Services.AddSingleton<IUserRepository>(new UserRepository(connectionString));
builder.Services.AddSingleton<AuthService>();

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.Cookie.Name = "SafeVault.Session";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.Events.OnRedirectToLogin = ctx =>
        {
            ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return Task.CompletedTask;
        };
        options.Events.OnRedirectToAccessDenied = ctx =>
        {
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            return Task.CompletedTask;
        };
    });

builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("AdminOnly", policy => policy.RequireRole("admin"));
    options.AddPolicy("UserOrAdmin", policy => policy.RequireRole("user", "admin"));
});

var app = builder.Build();

app.Use(async (context, next) =>
{
    context.Response.Headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self';";
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["X-Frame-Options"] = "DENY";
    await next();
});

app.UseStaticFiles();
app.UseAuthentication();
app.UseAuthorization();

// FIXED (VULN-02): Validates and HTML-escapes user-generated notes before rendering HTML
app.MapPost("/notes/preview", ([FromForm] string username, [FromForm] string note) =>
{
    if (!InputSanitizer.IsValidUsername(username))
        return Results.BadRequest("Invalid username.");

    string sanitizedNote;
    try
    {
        sanitizedNote = InputSanitizer.SanitizeUserContent(note, maxLength: 300);
    }
    catch (ArgumentException ex)
    {
        return Results.BadRequest(ex.Message);
    }

    string safeUser = InputSanitizer.EscapeForHtml(username);
    string safeNote = InputSanitizer.EscapeForHtml(sanitizedNote);

    string html = $"""
        <!DOCTYPE html>
        <html lang="en">
        <body>
            <h3>Note by {safeUser}</h3>
            <p>{safeNote}</p>
        </body>
        </html>
        """;

    return Results.Content(html, "text/html");
});

// Login endpoint: verifies credentials via BCrypt and issues role claim cookie
app.MapPost("/login", async (
    [FromForm] string username,
    [FromForm] string password,
    IUserRepository repo,
    AuthService authService,
    HttpContext httpContext,
    CancellationToken ct) =>
{
    UserDto? authenticatedUser = await authService.AuthenticateUserAsync(username, password, repo, ct);
    if (authenticatedUser is null)
        return Results.Unauthorized();

    var claims = new List<Claim>
    {
        new(ClaimTypes.NameIdentifier, authenticatedUser.UserId.ToString()),
        new(ClaimTypes.Name, authenticatedUser.Username),
        new(ClaimTypes.Email, authenticatedUser.Email),
        new(ClaimTypes.Role, authenticatedUser.Role)
    };

    var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
    await httpContext.SignInAsync(
        CookieAuthenticationDefaults.AuthenticationScheme,
        new ClaimsPrincipal(identity));

    return Results.Ok(new
    {
        Message = "Login successful",
        Username = authenticatedUser.Username,
        Role = authenticatedUser.Role
    });
});

// Accessible to any authenticated user ("user" or "admin")
app.MapGet("/user/profile", (ClaimsPrincipal user) =>
{
    string safeName = InputSanitizer.SanitizeForHtmlOutput(user.Identity?.Name);
    return Results.Ok($"Profile loaded for {safeName}");
}).RequireAuthorization("UserOrAdmin");

// Restricted exclusively to users with the "admin" role
app.MapGet("/admin/dashboard", (ClaimsPrincipal user) =>
{
    string safeName = InputSanitizer.SanitizeForHtmlOutput(user.Identity?.Name);
    return Results.Ok($"Welcome to the Admin Dashboard, {safeName}");
}).RequireAuthorization("AdminOnly");

app.Run();

public partial class Program { }