$login = Invoke-RestMethod -Uri 'http://localhost:3000/api/auth/login' -Method POST -Body '{"email":"admin@lumiplay.com","password":"admin123"}' -ContentType 'application/json'
Write-Host "Admin Login Success:" $login.success "Admin:" $login.admin.name
$token = $login.token
$headers = @{ Authorization = "Bearer $token" }
$analytics = Invoke-RestMethod -Uri 'http://localhost:3000/api/analytics' -Headers $headers
Write-Host "Total Revenue: `$$($analytics.metrics.totalRevenue)"
Write-Host "Total Orders: $($analytics.metrics.totalOrders)"
Write-Host "Total Products: $($analytics.metrics.totalProducts)"
Write-Host "Average Order Value: `$$($analytics.metrics.avgOrderValue)"
Write-Host "Low Stock Items: $($analytics.metrics.lowStockCount)"
