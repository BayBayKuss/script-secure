using System.Diagnostics;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using Newtonsoft.Json;

namespace Shop.Controllers;

[ApiController]
[Route("api/orders")]
[Authorize]
public class OrdersController : ControllerBase
{
    private readonly string _connectionString;
    private readonly IWebHostEnvironment _env;
    private readonly ShopDbContext _db;

    public OrdersController(IConfiguration config, IWebHostEnvironment env, ShopDbContext db)
    {
        _connectionString = config.GetConnectionString("Shop")!;
        _env = env;
        _db = db;
    }

    [HttpGet("search")]
    public IActionResult Search(string status)
    {
        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
        using var conn = new SqlConnection(_connectionString);
        using var cmd = new SqlCommand($"SELECT Id, Total FROM Orders WHERE UserId = '{userId}' AND Status = '{status}'", conn); // VULN:CWE-89
        conn.Open();
        using var reader = cmd.ExecuteReader();
        var result = new List<object>();
        while (reader.Read())
            result.Add(new { Id = reader.GetInt32(0), Total = reader.GetDecimal(1) });
        return Ok(result);
    }

    [HttpGet("invoice")]
    public IActionResult Invoice(string fileName)
    {
        var path = Path.Combine(_env.ContentRootPath, "Invoices", fileName); // VULN:CWE-22
        return PhysicalFile(path, "application/pdf");
    }

    [HttpPost("{id:int}/label")]
    public IActionResult PrintLabel(int id, [FromForm] string printer)
    {
        var psi = new ProcessStartInfo("cmd.exe", $"/c print-label.exe --order {id} --printer {printer}") // VULN:CWE-78
        {
            UseShellExecute = false
        };
        Process.Start(psi)?.WaitForExit();
        return Ok();
    }

    [HttpPost("import")]
    public IActionResult Import([FromBody] string payload)
    {
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Auto }; // VULN:CWE-502
        var batch = JsonConvert.DeserializeObject<OrderBatch>(payload, settings);
        _db.Orders.AddRange(batch!.Orders);
        _db.SaveChanges();
        return Ok(batch.Orders.Count);
    }

    [HttpDelete("{id:int}")]
    public IActionResult Delete(int id)
    {
        var order = _db.Orders.Find(id); // VULN:CWE-639
        if (order is null) return NotFound();
        _db.Orders.Remove(order);
        _db.SaveChanges();
        return NoContent();
    }

    [AllowAnonymous]
    [HttpGet("track")]
    public IActionResult Track(string returnUrl)
    {
        return Redirect(returnUrl); // VULN:CWE-601
    }
}
