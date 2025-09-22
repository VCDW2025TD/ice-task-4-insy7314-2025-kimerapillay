using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

// ---------- Baseline security headers (rough Helmet equivalents) ----------
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
    ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
    ctx.Response.Headers["X-Frame-Options"] = "DENY"; // clickjacking
    ctx.Response.Headers["X-XSS-Protection"] = "0";   // modern browsers rely on CSP
    ctx.Response.Headers["Permissions-Policy"] =
        "geolocation=(), microphone=(), camera=(), fullscreen=()"; // tighten as needed
    await next();
});

// ---------- CSP: report-only in Development, enforced in non-Development ----------
var isDev = app.Environment.IsDevelopment();

// Adjust this if your API runs on a different port/protocol.
// Example below allows your own origin ('self') plus http://localhost:5000 for XHR/fetch.
var connectSrcExtra = "http://localhost:5000"; // change to your actual backend if needed

// Build the CSP string (matches your brief)
var cspValue =
    "default-src 'self'; " +
    "script-src 'self' https://apis.google.com; " +
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
    "font-src 'self' https://fonts.gstatic.com; " +
    "img-src 'self' data:; " +
    $"connect-src 'self' {connectSrcExtra}; " +
    "frame-ancestors 'none'; " +
    "base-uri 'self'; " +
    "form-action 'self'; " +
    "report-uri /csp-report";

// Send either Content-Security-Policy-Report-Only (dev) or Content-Security-Policy (prod)
app.Use(async (ctx, next) =>
{
    var headerName = app.Environment.IsDevelopment()
        ? "Content-Security-Policy-Report-Only"
        : "Content-Security-Policy";

    ctx.Response.Headers[headerName] = cspValue;
    await next();
});

// Parse JSON (and CSP reports)
app.Use(async (ctx, next) =>
{
    // Allow "application/csp-report" as JSON
    if (ctx.Request.ContentType?.Contains("application/csp-report") == true)
        ctx.Request.ContentType = "application/json";

    await next();
});

// Receive browser CSP violation reports
app.MapPost("/csp-report", async (HttpRequest req) =>
{
    try
    {
        using var doc = await JsonDocument.ParseAsync(req.Body);
        Console.WriteLine("CSP Violation Report:\n" +
            JsonSerializer.Serialize(doc, new JsonSerializerOptions { WriteIndented = true }));
    }
    catch
    {
        Console.WriteLine("CSP report received (could not parse JSON).");
    }
    return Results.NoContent();
});

// Example health route
app.MapGet("/api/health", () => Results.Json(new { ok = true, env = app.Environment.EnvironmentName, ts = DateTime.UtcNow }));

// Force HTTPS in non-Dev (optional)
if (!isDev) app.UseHsts();
app.UseHttpsRedirection();

app.Run();
