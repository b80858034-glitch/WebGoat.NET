using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using System.Diagnostics;
using System.Runtime.Serialization.Formatters.Binary;

namespace DemoApp.Controllers;

[ApiController]
[Route("api/v1/vuln")]
public class VulnerableController : ControllerBase
{
    // 1) Hardcoded secret (credentials in code)
    private const string DbPassword = "P@ssw0rd123!"; // intentionally bad
    private const string ConnString =
        "Server=localhost;Database=DemoDb;User Id=sa;Password=" + DbPassword + ";TrustServerCertificate=True;";

    // 2) SQL Injection: string concatenation with untrusted input
    // GET /api/v1/vuln/user?name=alice
    [HttpGet("user")]
    public IActionResult GetUser([FromQuery] string name)
    {
        var sql = "SELECT Id, Name, Email FROM Users WHERE Name = '" + name + "'"; // intentionally bad

        using var con = new SqlConnection(ConnString);
        using var cmd = new SqlCommand(sql, con);
        con.Open();

        using var r = cmd.ExecuteReader();
        var results = new List<object>();
        while (r.Read())
            results.Add(new { Id = r.GetInt32(0), Name = r.GetString(1), Email = r.GetString(2) });

        return Ok(results);
    }

    // 3) Command Injection: passing user input into shell command
    // POST /api/v1/vuln/ping  body: "8.8.8.8"
    [HttpPost("ping")]
    public IActionResult Ping([FromBody] string host)
    {
        // intentionally bad: user input goes into command arguments
        var psi = new ProcessStartInfo
        {
            FileName = "/bin/bash",
            Arguments = "-lc \"ping -c 1 " + host + "\"",
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        using var p = Process.Start(psi)!;
        var output = p.StandardOutput.ReadToEnd();
        var err = p.StandardError.ReadToEnd();

        return Ok(new { output, err });
    }

    // 4) Path Traversal: reading arbitrary files from disk
    // GET /api/v1/vuln/read?file=../../../../etc/passwd
    [HttpGet("read")]
    public IActionResult ReadFile([FromQuery] string file)
    {
        var baseDir = Path.Combine(AppContext.BaseDirectory, "public");
        var fullPath = Path.Combine(baseDir, file); // intentionally bad: no normalization/allowlist
        var text = System.IO.File.ReadAllText(fullPath);
        return Ok(text);
    }

    // 5) Insecure Deserialization (BinaryFormatter)
    // POST /api/v1/vuln/deserialize  body: base64
    [HttpPost("deserialize")]
    public IActionResult Deserialize([FromBody] string base64)
    {
#pragma warning disable SYSLIB0011 // BinaryFormatter obsolete
        var bytes = Convert.FromBase64String(base64);
        using var ms = new MemoryStream(bytes);
        var bf = new BinaryFormatter(); // intentionally bad
        var obj = bf.Deserialize(ms);
#pragma warning restore SYSLIB0011

        return Ok(new { type = obj?.GetType().FullName, value = obj?.ToString() });
    }
}
