using System.Diagnostics;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

namespace Shop.Controllers;

[ApiController]
[Route("api/account")]
[Authorize]
public class AccountControllerSafe : ControllerBase
{
    private static readonly HashSet<string> Printers = new() { "front-desk", "warehouse-1", "warehouse-2" };
    private readonly string _connectionString;
    private readonly IWebHostEnvironment _env;
    private readonly ShopDbContext _db;

    public AccountControllerSafe(IConfiguration config, IWebHostEnvironment env, ShopDbContext db)
    {
        _connectionString = config.GetConnectionString("Shop")!;
        _env = env;
        _db = db;
    }

    private string CurrentUserId => User.FindFirstValue(ClaimTypes.NameIdentifier)!;

    [HttpGet("orders")]
    public IActionResult Orders(string status)
    {
        using var conn = new SqlConnection(_connectionString);
        using var cmd = new SqlCommand("SELECT Id, Total FROM Orders WHERE UserId = @uid AND Status = @status", conn);
        cmd.Parameters.AddWithValue("@uid", CurrentUserId);
        cmd.Parameters.AddWithValue("@status", status ?? "open");
        conn.Open();
        using var reader = cmd.ExecuteReader();
        var result = new List<object>();
        while (reader.Read())
            result.Add(new { Id = reader.GetInt32(0), Total = reader.GetDecimal(1) });
        return Ok(result);
    }

    [HttpGet("statement")]
    public IActionResult Statement(string fileName)
    {
        var root = Path.GetFullPath(Path.Combine(_env.ContentRootPath, "Statements", CurrentUserId));
        var path = Path.GetFullPath(Path.Combine(root, Path.GetFileName(fileName ?? "")));
        if (!path.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal) || !System.IO.File.Exists(path))
            return NotFound();
        return PhysicalFile(path, "application/pdf");
    }

    [HttpPost("orders/{id:int}/label")]
    public IActionResult PrintLabel(int id, [FromForm] string printer)
    {
        if (!Printers.Contains(printer)) return BadRequest();
        if (!_db.Orders.Any(o => o.Id == id && o.UserId == CurrentUserId)) return NotFound();
        var psi = new ProcessStartInfo("print-label.exe") { UseShellExecute = false };
        psi.ArgumentList.Add("--order");
        psi.ArgumentList.Add(id.ToString());
        psi.ArgumentList.Add("--printer");
        psi.ArgumentList.Add(printer);
        Process.Start(psi)?.WaitForExit();
        return Ok();
    }

    [HttpPost("preferences")]
    public IActionResult Preferences([FromBody] JsonElement body)
    {
        var prefs = body.Deserialize<PreferencesDto>();
        if (prefs is null) return BadRequest();
        var user = _db.Users.Find(CurrentUserId);
        if (user is null) return NotFound();
        user.Theme = prefs.Theme == "dark" ? "dark" : "light";
        _db.SaveChanges();
        return NoContent();
    }

    [HttpDelete("orders/{id:int}")]
    public IActionResult Cancel(int id)
    {
        var order = _db.Orders.SingleOrDefault(o => o.Id == id && o.UserId == CurrentUserId);
        if (order is null) return NotFound();
        _db.Orders.Remove(order);
        _db.SaveChanges();
        return NoContent();
    }

    [AllowAnonymous]
    [HttpGet("continue")]
    public IActionResult Continue(string returnUrl)
    {
        return Url.IsLocalUrl(returnUrl) ? LocalRedirect(returnUrl) : Redirect("/");
    }
}
