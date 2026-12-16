using BCrypt.Net;
using SafeVault.Api.Data;

namespace SafeVault.Api.Services;

public interface IUserRepository
{
    Task<int> CreateUserAsync(string username, string email, string passwordHash, string role = "user", CancellationToken ct = default);
    Task<UserDto?> GetUserByUsernameAsync(string username, CancellationToken ct = default);
}

public sealed class AuthService
{
    private const int WorkFactor = 12;

    public string HashPassword(string plainPassword)
    {
        if (string.IsNullOrWhiteSpace(plainPassword) || plainPassword.Length < 8)
            throw new ArgumentException("Password must be at least 8 characters long.", nameof(plainPassword));

        return BCrypt.Net.BCrypt.HashPassword(plainPassword, WorkFactor);
    }

    public bool VerifyPassword(string plainPassword, string hashedPassword)
    {
        if (string.IsNullOrWhiteSpace(plainPassword) || string.IsNullOrWhiteSpace(hashedPassword))
            return false;

        return BCrypt.Net.BCrypt.Verify(plainPassword, hashedPassword);
    }

    public async Task<UserDto?> AuthenticateUserAsync(
        string username,
        string password,
        IUserRepository userRepository,
        CancellationToken ct = default)
    {
        if (!InputSanitizer.IsValidUsername(username) || string.IsNullOrWhiteSpace(password))
            return null;

        UserDto? user = await userRepository.GetUserByUsernameAsync(username, ct);
        if (user is null)
            return null;

        bool isPasswordValid = VerifyPassword(password, user.PasswordHash);
        return isPasswordValid ? user : null;
    }
}