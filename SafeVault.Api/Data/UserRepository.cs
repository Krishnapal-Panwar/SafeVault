using MySqlConnector;
using SafeVault.Api.Services;

namespace SafeVault.Api.Data;

public sealed record UserDto(int UserId, string Username, string Email, string PasswordHash, string Role);

public sealed class UserRepository : IUserRepository
{
    private readonly string _connectionString;

    public UserRepository(string connectionString)
    {
        _connectionString = connectionString;
    }

    public async Task<int> CreateUserAsync(
        string username,
        string email,
        string passwordHash,
        string role = "user",
        CancellationToken ct = default)
    {
        if (!InputSanitizer.IsValidUsername(username))
            throw new ArgumentException("Invalid username.", nameof(username));

        if (!InputSanitizer.IsValidEmail(email))
            throw new ArgumentException("Invalid email.", nameof(email));

        string normalizedRole = role.Trim().ToLowerInvariant();
        if (normalizedRole is not ("user" or "admin"))
            throw new ArgumentException("Role must be 'user' or 'admin'.", nameof(role));

        const string sql = """
            INSERT INTO Users (Username, Email, PasswordHash, Role)
            VALUES (@Username, @Email, @PasswordHash, @Role);
            SELECT LAST_INSERT_ID();
            """;

        await using var connection = new MySqlConnection(_connectionString);
        await using var command = new MySqlCommand(sql, connection);

        command.Parameters.Add("@Username", MySqlDbType.VarChar, 50).Value = username;
        command.Parameters.Add("@Email", MySqlDbType.VarChar, 100).Value = email;
        command.Parameters.Add("@PasswordHash", MySqlDbType.VarChar, 255).Value = passwordHash;
        command.Parameters.Add("@Role", MySqlDbType.VarChar, 20).Value = normalizedRole;

        await connection.OpenAsync(ct);
        object? id = await command.ExecuteScalarAsync(ct);
        return Convert.ToInt32(id);
    }

    public async Task<UserDto?> GetUserByUsernameAsync(string username, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(username))
            return null;
            
       string escapedTerm = InputSanitizer.EscapeSqlLikePattern(username.Trim());

        const string sql = """
            SELECT UserID, Username, Email, PasswordHash, Role
            FROM Users
            WHERE Username LIKE @SearchPattern ESCAPE '\'
            ORDER BY Username ASC
            LIMIT 50;
            """;

        await using var connection = new MySqlConnection(_connectionString);
        await using var command = new MySqlCommand(sql, connection);
        command.Parameters.Add("@SearchPattern", MySqlDbType.VarChar, 110).Value = $"%{escapedTerm}%";

        await connection.OpenAsync(ct);
        await using var reader = await command.ExecuteReaderAsync(ct);

        var results = new List<UserDto>();
        while (await reader.ReadAsync(ct))
        {
            results.Add(new UserDto(
                reader.GetInt32("UserID"),
                reader.GetString("Username"),
                reader.GetString("Email"),
                reader.GetString("PasswordHash"),
                reader.GetString("Role")));
        }

        return results.FirstOrDefault();
    }
}