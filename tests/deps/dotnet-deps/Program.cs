using Newtonsoft.Json;

var payload = JsonConvert.SerializeObject(new { message = "hello from dotnet deps fixture" });
Console.WriteLine(payload);
