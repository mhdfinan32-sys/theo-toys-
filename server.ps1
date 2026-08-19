# LumiPlay Toys - Native PowerShell REST API & Static Web Server
# Zero-dependency, runs directly on Windows

$Port = 3000
$PublicDir = $PSScriptRoot
$DbFile = Join-Path $PublicDir "data\db.json"

$Global:ActiveSessions = @{}

function Get-DB {
    if (-not (Test-Path $DbFile)) {
        $initial = @{
            admins = @(); settings = @{}; promos = @(); products = @(); orders = @(); reviews = @(); inquiries = @()
        } | ConvertTo-Json -Depth 10
        $initial | Set-Content -Path $DbFile -Encoding UTF8
    }
    $json = Get-Content -Path $DbFile -Raw -Encoding UTF8
    return ($json | ConvertFrom-Json)
}

function Save-DB ($database) {
    $json = $database | ConvertTo-Json -Depth 10
    $json | Set-Content -Path $DbFile -Encoding UTF8
}

function Get-MimeType ($filePath) {
    $ext = [System.IO.Path]::GetExtension($filePath).ToLower()
    switch ($ext) {
        '.html' { return 'text/html; charset=utf-8' }
        '.css'  { return 'text/css; charset=utf-8' }
        '.js'   { return 'application/javascript; charset=utf-8' }
        '.json' { return 'application/json; charset=utf-8' }
        '.png'  { return 'image/png' }
        '.jpg'  { return 'image/jpeg' }
        '.jpeg' { return 'image/jpeg' }
        '.svg'  { return 'image/svg+xml' }
        '.ico'  { return 'image/x-icon' }
        '.woff2'{ return 'font/woff2' }
        '.mp3'  { return 'audio/mpeg' }
        Default { return 'application/octet-stream' }
    }
}

function Send-JsonResponse ($response, $statusCode, $obj) {
    $response.StatusCode = $statusCode
    $response.ContentType = 'application/json; charset=utf-8'
    $response.AddHeader('Access-Control-Allow-Origin', '*')
    $response.AddHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS')
    $response.AddHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization')
    
    $json = $obj | ConvertTo-Json -Depth 10 -Compress
    $buffer = [System.Text.Encoding]::UTF8.GetBytes($json)
    $response.ContentLength64 = $buffer.Length
    $response.OutputStream.Write($buffer, 0, $buffer.Length)
    $response.OutputStream.Close()
}

function Read-RequestBody ($request) {
    if (-not $request.HasEntityBody) { return @{} }
    $reader = New-Object System.IO.StreamReader($request.InputStream, $request.ContentEncoding)
    $body = $reader.ReadToEnd()
    $reader.Close()
    if ([string]::IsNullOrWhiteSpace($body)) { return @{} }
    try {
        return ($body | ConvertFrom-Json)
    } catch {
        return @{}
    }
}

function Verify-AdminToken ($request) {
    $authHeader = $request.Headers['Authorization']
    if (-not $authHeader) { return $null }
    if ($authHeader -match '^Bearer\s+(.+)$') {
        $token = $matches[1].Trim()
        if ($Global:ActiveSessions.ContainsKey($token)) {
            $sess = $Global:ActiveSessions[$token]
            if ((Get-Date) -lt $sess.ExpiresAt) {
                return $sess
            } else {
                $Global:ActiveSessions.Remove($token)
            }
        }
    }
    return $null
}

# Start Listener
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add("http://localhost:$Port/")
$listener.Prefixes.Add("http://127.0.0.1:$Port/")

try {
    $listener.Start()
} catch {
    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add("http://localhost:$Port/")
    $listener.Start()
}

Write-Host "======================================================" -ForegroundColor Cyan
Write-Host "LumiPlay Toys Windows Backend Server Running!" -ForegroundColor Green
Write-Host "Storefront:       http://localhost:$Port/index.html" -ForegroundColor Yellow
Write-Host "Admin Portal:     http://localhost:$Port/admin.html" -ForegroundColor Magenta
Write-Host "REST API:         http://localhost:$Port/api/" -ForegroundColor White
Write-Host "======================================================" -ForegroundColor Cyan

while ($listener.IsListening) {
    $context = $listener.GetContext()
    $request = $context.Request
    $response = $context.Response

    $method = $request.HttpMethod.ToUpper()
    $rawUrl = $request.Url.LocalPath
    $query = $request.QueryString

    # CORS Preflight
    if ($method -eq 'OPTIONS') {
        $response.StatusCode = 204
        $response.AddHeader('Access-Control-Allow-Origin', '*')
        $response.AddHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS')
        $response.AddHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization')
        $response.AddHeader('Access-Control-Max-Age', '86400')
        $response.OutputStream.Close()
        continue
    }

    # ================= API ROUTING =================
    if ($rawUrl.StartsWith('/api/')) {
        $db = Get-DB

        # 1. AUTH
        if ($rawUrl -eq '/api/auth/login' -and $method -eq 'POST') {
            $body = Read-RequestBody $request
            $email = [string]$body.email
            $password = [string]$body.password

            $admin = $db.admins | Where-Object { $_.email.ToLower() -eq $email.ToLower().Trim() }
            if ($admin -and $admin.password -eq $password) {
                $token = 'lumi_' + [System.Guid]::NewGuid().ToString('N')
                $Global:ActiveSessions[$token] = @{
                    Id = $admin.id
                    Name = $admin.name
                    Email = $admin.email
                    Role = $admin.role
                    ExpiresAt = (Get-Date).AddHours(24)
                }
                $admin.lastLogin = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                Save-DB $db
                Send-JsonResponse $response 200 @{
                    success = $true
                    token = $token
                    user = @{ id = $admin.id; name = $admin.name; email = $admin.email; role = $admin.role }
                }
                continue
            }
            Send-JsonResponse $response 401 @{ success = $false; error = 'Invalid email or password' }
            continue
        }

        if ($rawUrl -eq '/api/auth/me' -and $method -eq 'GET') {
            $session = Verify-AdminToken $request
            if (-not $session) {
                Send-JsonResponse $response 401 @{ success = $false; error = 'Unauthorized or expired session' }
                continue
            }
            Send-JsonResponse $response 200 @{ success = $true; user = $session }
            continue
        }

        if ($rawUrl -eq '/api/auth/logout' -and $method -eq 'POST') {
            $authHeader = $request.Headers['Authorization']
            if ($authHeader -match '^Bearer\s+(.+)$') {
                $Global:ActiveSessions.Remove($matches[1].Trim())
            }
            Send-JsonResponse $response 200 @{ success = $true; message = 'Logged out' }
            continue
        }

        if ($rawUrl -eq '/api/auth/change-password' -and $method -eq 'POST') {
            $session = Verify-AdminToken $request
            if (-not $session) {
                Send-JsonResponse $response 401 @{ success = $false; error = 'Unauthorized' }
                continue
            }
            $body = Read-RequestBody $request
            if (-not $body.newPassword -or $body.newPassword.Length -lt 6) {
                Send-JsonResponse $response 400 @{ success = $false; error = 'Password must be at least 6 characters' }
                continue
            }
            $admin = $db.admins | Where-Object { $_.id -eq $session.Id }
            if (-not $admin -or $admin.password -ne $body.currentPassword) {
                Send-JsonResponse $response 400 @{ success = $false; error = 'Current password is incorrect' }
                continue
            }
            $admin.password = [string]$body.newPassword
            Save-DB $db
            Send-JsonResponse $response 200 @{ success = $true; message = 'Password updated' }
            continue
        }

        # 2. PRODUCTS
        if ($rawUrl -eq '/api/products' -and $method -eq 'GET') {
            $products = @($db.products)
            $cat = $query['category']
            $age = $query['age']
            $search = $query['search']

            if ($cat -and $cat -ne 'all') { $products = @($products | Where-Object { $_.category -eq $cat }) }
            if ($age -and $age -ne 'all') { $products = @($products | Where-Object { $_.ageGroup -eq $age }) }
            if ($search) {
                $q = $search.ToLower()
                $products = @($products | Where-Object { $_.name.ToLower().Contains($q) -or $_.description.ToLower().Contains($q) })
            }
            Send-JsonResponse $response 200 @{ success = $true; count = $products.Count; products = $products }
            continue
        }

        if ($rawUrl.StartsWith('/api/products/') -and $rawUrl.EndsWith('/stock') -and $method -eq 'PATCH') {
            $session = Verify-AdminToken $request
            if (-not $session) {
                Send-JsonResponse $response 401 @{ success = $false; error = 'Admin authorization required' }
                continue
            }
            $parts = $rawUrl.Split('/')
            $id = $parts[3]
            $body = Read-RequestBody $request
            $product = $db.products | Where-Object { $_.id -eq $id }
            if (-not $product) {
                Send-JsonResponse $response 404 @{ success = $false; error = 'Product not found' }
                continue
            }
            if ($body.stockCount -ne $null) {
                $product.stockCount = [int]$body.stockCount
                $product.inStock = ($product.stockCount -gt 0)
            }
            if ($body.inStock -ne $null) {
                $product.inStock = [bool]$body.inStock
            }
            Save-DB $db
            Send-JsonResponse $response 200 @{ success = $true; product = $product }
            continue
        }

        if ($rawUrl.StartsWith('/api/products/') -and $method -eq 'GET') {
            $id = $rawUrl.Substring('/api/products/'.Length)
            $product = $db.products | Where-Object { $_.id -eq $id }
            if (-not $product) {
                Send-JsonResponse $response 404 @{ success = $false; error = 'Product not found' }
                continue
            }
            Send-JsonResponse $response 200 @{ success = $true; product = $product }
            continue
        }

        if ($rawUrl -eq '/api/products' -and $method -eq 'POST') {
            $session = Verify-AdminToken $request
            if (-not $session) {
                Send-JsonResponse $response 401 @{ success = $false; error = 'Admin authorization required' }
                continue
            }
            $body = Read-RequestBody $request
            $newProd = @{
                id = 'toy-' + (Get-Date -UFormat %s)
                name = [string]$body.name
                category = if ($body.category) { [string]$body.category } else { 'stem' }
                ageGroup = if ($body.ageGroup) { [string]$body.ageGroup } else { '6-8' }
                ageLabel = if ($body.ageLabel) { [string]$body.ageLabel } else { 'All Ages' }
                price = [double]$body.price
                originalPrice = if ($body.originalPrice) { [double]$body.originalPrice } else { [double]$body.price * 1.25 }
                rating = 5.0
                reviewsCount = 0
                badge = if ($body.badge) { [string]$body.badge } else { 'New Arrival' }
                isEco = [bool]$body.isEco
                isStem = [bool]$body.isStem
                inStock = $true
                stockCount = if ($body.stockCount) { [int]$body.stockCount } else { 20 }
                image = if ($body.image) { [string]$body.image } else { 'https://images.unsplash.com/photo-1596461404969-9ae70f2830c1?auto=format' }
                gallery = @([string]$body.image)
                description = [string]$body.description
                benefits = if ($body.benefits) { @($body.benefits) } else { @('Creativity', 'Fine Motor Skills') }
                safety = if ($body.safety) { @($body.safety) } else { @('100% Non-Toxic', 'ASTM F963 Certified') }
                dimensions = if ($body.dimensions) { [string]$body.dimensions } else { 'Standard' }
                material = if ($body.material) { [string]$body.material } else { 'Eco-friendly Plastic and Wood' }
            }
            $db.products = @($newProd) + @($db.products)
            Save-DB $db
            Send-JsonResponse $response 201 @{ success = $true; product = $newProd }
            continue
        }

        if ($rawUrl.StartsWith('/api/products/') -and $method -eq 'PUT') {
            $session = Verify-AdminToken $request
            if (-not $session) {
                Send-JsonResponse $response 401 @{ success = $false; error = 'Admin authorization required' }
                continue
            }
            $id = $rawUrl.Substring('/api/products/'.Length)
            $body = Read-RequestBody $request
            $product = $db.products | Where-Object { $_.id -eq $id }
            if (-not $product) {
                Send-JsonResponse $response 404 @{ success = $false; error = 'Product not found' }
                continue
            }
            if ($body.name) { $product.name = [string]$body.name }
            if ($body.price) { $product.price = [double]$body.price }
            if ($body.category) { $product.category = [string]$body.category }
            if ($body.ageGroup) { $product.ageGroup = [string]$body.ageGroup }
            if ($body.stockCount -ne $null) { $product.stockCount = [int]$body.stockCount }
            if ($body.description) { $product.description = [string]$body.description }
            if ($body.image) { $product.image = [string]$body.image }
            if ($body.badge) { $product.badge = [string]$body.badge }
            Save-DB $db
            Send-JsonResponse $response 200 @{ success = $true; product = $product }
            continue
        }

        if ($rawUrl.StartsWith('/api/products/') -and $method -eq 'DELETE') {
            $session = Verify-AdminToken $request
            if (-not $session) {
                Send-JsonResponse $response 401 @{ success = $false; error = 'Admin authorization required' }
                continue
            }
            $id = $rawUrl.Substring('/api/products/'.Length)
            $db.products = @($db.products | Where-Object { $_.id -ne $id })
            Save-DB $db
            Send-JsonResponse $response 200 @{ success = $true; message = 'Product deleted' }
            continue
        }

        # 3. ORDERS
        if ($rawUrl -eq '/api/orders' -and $method -eq 'GET') {
            $session = Verify-AdminToken $request
            if (-not $session) {
                Send-JsonResponse $response 401 @{ success = $false; error = 'Admin authorization required' }
                continue
            }
            $orders = @($db.orders)
            $status = $query['status']
            if ($status -and $status -ne 'all') {
                $orders = @($orders | Where-Object { $_.status.ToLower() -eq $status.ToLower() })
            }
            Send-JsonResponse $response 200 @{ success = $true; count = $orders.Count; orders = $orders }
            continue
        }

        if ($rawUrl -eq '/api/orders' -and $method -eq 'POST') {
            $body = Read-RequestBody $request
            $cust = $body.customer
            $items = $body.items
            if (-not $cust -or -not $items) {
                Send-JsonResponse $response 400 @{ success = $false; error = 'Customer info and items required' }
                continue
            }

            $orderId = 'LP-' + (Get-Random -Minimum 100000 -Maximum 999999)
            $subtotal = 0.0
            $orderItems = @()

            foreach ($it in $items) {
                $p = $db.products | Where-Object { $_.id -eq $it.id }
                $pr = if ($p) { [double]$p.price } else { [double]$it.price }
                $qty = if ($it.quantity) { [int]$it.quantity } else { 1 }
                $subtotal += ($pr * $qty)

                if ($p) {
                    $p.stockCount = [Math]::Max(0, ($p.stockCount - $qty))
                    $p.inStock = ($p.stockCount -gt 0)
                }

                $orderItems += @{
                    id = [string]$it.id
                    name = if ($p) { $p.name } else { [string]$it.name }
                    price = $pr
                    quantity = $qty
                    image = if ($p) { $p.image } else { [string]$it.image }
                }
            }

            $discount = 0.0
            $freeShipping = ($subtotal -ge 49.00)
            if ($body.promoCode) {
                $code = [string]$body.promoCode
                $promo = $db.promos | Where-Object { $_.code.ToUpper() -eq $code.ToUpper() -and $_.active }
                if ($promo) {
                    if ($promo.type -eq 'percentage') { $discount = $subtotal * [double]$promo.discount }
                    elseif ($promo.type -eq 'fixed') { $discount = [Math]::Min($subtotal, [double]$promo.discount) }
                    if ($promo.freeShipping) { $freeShipping = $true }
                    $promo.usageCount = ($promo.usageCount + 1)
                }
            }

            $shipping = if ($freeShipping) { 0.0 } else { 5.99 }
            $taxable = [Math]::Max(0.0, ($subtotal - $discount))
            $tax = [Math]::Round(($taxable * 0.07), 2)
            $total = [Math]::Round(($taxable + $shipping + $tax), 2)

            $newOrder = @{
                id = $orderId
                createdAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                customer = @{
                    firstName = [string]$cust.firstName
                    lastName = [string]$cust.lastName
                    email = [string]$cust.email
                    phone = [string]$cust.phone
                    address = [string]$cust.address
                    city = [string]$cust.city
                    stateZip = [string]$cust.stateZip
                }
                items = $orderItems
                subtotal = [Math]::Round($subtotal, 2)
                promoCode = if ($body.promoCode) { [string]$body.promoCode } else { $null }
                discount = [Math]::Round($discount, 2)
                shipping = [Math]::Round($shipping, 2)
                tax = $tax
                total = $total
                status = 'Pending'
                paymentMethod = if ($body.paymentMethod) { [string]$body.paymentMethod } else { 'Credit Card' }
                notes = if ($body.notes) { [string]$body.notes } else { 'Standard Order' }
            }

            $db.orders = @($newOrder) + @($db.orders)
            Save-DB $db
            Send-JsonResponse $response 201 @{ success = $true; order = $newOrder }
            continue
        }

        if ($rawUrl.StartsWith('/api/orders/') -and $rawUrl.EndsWith('/status') -and $method -eq 'PATCH') {
            $session = Verify-AdminToken $request
            if (-not $session) {
                Send-JsonResponse $response 401 @{ success = $false; error = 'Admin authorization required' }
                continue
            }
            $parts = $rawUrl.Split('/')
            $id = $parts[3]
            $body = Read-RequestBody $request
            $order = $db.orders | Where-Object { $_.id -eq $id }
            if (-not $order) {
                Send-JsonResponse $response 404 @{ success = $false; error = 'Order not found' }
                continue
            }
            if ($body.status) { $order.status = [string]$body.status }
            if ($body.notes) { $order.notes = [string]$body.notes }
            Save-DB $db
            Send-JsonResponse $response 200 @{ success = $true; order = $order }
            continue
        }

        # 4. PROMOS
        if ($rawUrl -eq '/api/promos' -and $method -eq 'GET') {
            Send-JsonResponse $response 200 @{ success = $true; promos = @($db.promos) }
            continue
        }

        if ($rawUrl -eq '/api/promos/validate' -and $method -eq 'POST') {
            $body = Read-RequestBody $request
            $code = [string]$body.code
            $promo = $db.promos | Where-Object { $_.code.ToUpper() -eq $code.ToUpper().Trim() -and $_.active }
            if (-not $promo) {
                Send-JsonResponse $response 404 @{ success = $false; error = 'Invalid or expired promo code' }
                continue
            }
            Send-JsonResponse $response 200 @{ success = $true; promo = $promo }
            continue
        }

        if ($rawUrl -eq '/api/promos' -and $method -eq 'POST') {
            $session = Verify-AdminToken $request
            if (-not $session) {
                Send-JsonResponse $response 401 @{ success = $false; error = 'Admin authorization required' }
                continue
            }
            $body = Read-RequestBody $request
            $newPromo = @{
                code = [string]$body.code.ToUpper().Trim()
                discount = if ($body.discount) { [double]$body.discount } else { 0.10 }
                type = if ($body.type) { [string]$body.type } else { 'percentage' }
                label = if ($body.label) { [string]$body.label } else { 'Special Promo' }
                freeShipping = [bool]$body.freeShipping
                active = $true
                usageCount = 0
            }
            $db.promos = @($db.promos | Where-Object { $_.code -ne $newPromo.code }) + @($newPromo)
            Save-DB $db
            Send-JsonResponse $response 201 @{ success = $true; promo = $newPromo }
            continue
        }

        # 5. ANALYTICS
        if ($rawUrl -eq '/api/analytics' -and $method -eq 'GET') {
            $session = Verify-AdminToken $request
            if (-not $session) {
                Send-JsonResponse $response 401 @{ success = $false; error = 'Admin authorization required' }
                continue
            }
            $orders = @($db.orders)
            $products = @($db.products)

            $totalRev = 0.0
            $pending = 0; $processing = 0; $delivered = 0; $cancelled = 0

            foreach ($o in $orders) {
                if ($o.status -ne 'Cancelled') { $totalRev += [double]$o.total }
                switch ($o.status.ToLower()) {
                    'pending' { $pending++ }
                    'processing' { $processing++ }
                    'delivered' { $delivered++ }
                    'cancelled' { $cancelled++ }
                }
            }

            $lowStock = @($products | Where-Object { $_.stockCount -le 10 })
            $avgOrder = if ($orders.Count -gt 0) { $totalRev / [Math]::Max(1, ($orders.Count - $cancelled)) } else { 0.0 }

            Send-JsonResponse $response 200 @{
                success = $true
                metrics = @{
                    totalRevenue = [Math]::Round($totalRev, 2)
                    totalOrders = $orders.Count
                    avgOrderValue = [Math]::Round($avgOrder, 2)
                    totalProducts = $products.Count
                    lowStockCount = $lowStock.Count
                    statusBreakdown = @{
                        pending = $pending
                        processing = $processing
                        delivered = $delivered
                        cancelled = $cancelled
                    }
                }
                lowStockProducts = @($lowStock | Select-Object -First 5)
                recentOrders = @($orders | Select-Object -First 5)
            }
            continue
        }

        # 6. SETTINGS
        if ($rawUrl -eq '/api/settings' -and $method -eq 'GET') {
            Send-JsonResponse $response 200 @{ success = $true; settings = $db.settings }
            continue
        }

        if ($rawUrl -eq '/api/settings' -and $method -eq 'PUT') {
            $session = Verify-AdminToken $request
            if (-not $session) {
                Send-JsonResponse $response 401 @{ success = $false; error = 'Admin authorization required' }
                continue
            }
            $body = Read-RequestBody $request
            if ($body.announcement) { $db.settings.announcement = [string]$body.announcement }
            if ($body.freeShippingThreshold) { $db.settings.freeShippingThreshold = [double]$body.freeShippingThreshold }
            if ($body.supportEmail) { $db.settings.supportEmail = [string]$body.supportEmail }
            if ($body.supportPhone) { $db.settings.supportPhone = [string]$body.supportPhone }
            Save-DB $db
            Send-JsonResponse $response 200 @{ success = $true; settings = $db.settings }
            continue
        }

        # 7. INQUIRIES & REVIEWS
        if ($rawUrl -eq '/api/inquiries' -and $method -eq 'POST') {
            $body = Read-RequestBody $request
            $newInq = @{
                id = 'inq-' + (Get-Date -UFormat %s)
                createdAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                name = [string]$body.name
                email = [string]$body.email
                subject = [string]$body.subject
                message = [string]$body.message
                status = 'unread'
            }
            $db.inquiries = @($newInq) + @($db.inquiries)
            Save-DB $db
            Send-JsonResponse $response 201 @{ success = $true; inquiry = $newInq }
            continue
        }

        if ($rawUrl -eq '/api/inquiries' -and $method -eq 'GET') {
            $session = Verify-AdminToken $request
            if (-not $session) {
                Send-JsonResponse $response 401 @{ success = $false; error = 'Admin authorization required' }
                continue
            }
            Send-JsonResponse $response 200 @{ success = $true; inquiries = @($db.inquiries) }
            continue
        }

        Send-JsonResponse $response 404 @{ success = $false; error = 'Endpoint not found' }
        continue
    }

    # ================= STATIC FILE ROUTING =================
    $relPath = $rawUrl
    if ($relPath -eq '/' -or [string]::IsNullOrEmpty($relPath)) { $relPath = '/index.html' }
    elseif ($relPath -eq '/admin') { $relPath = '/admin.html' }

    $filePath = Join-Path $PublicDir ($relPath.TrimStart('/').Replace('/', '\'))

    if (Test-Path $filePath -PathType Leaf) {
        $bytes = [System.IO.File]::ReadAllBytes($filePath)
        $response.StatusCode = 200
        $response.ContentType = Get-MimeType $filePath
        $response.AddHeader('Cache-Control', 'no-cache')
        $response.ContentLength64 = $bytes.Length
        $response.OutputStream.Write($bytes, 0, $bytes.Length)
        $response.OutputStream.Close()
    } else {
        $response.StatusCode = 404
        $response.ContentType = 'text/plain; charset=utf-8'
        $msg = [System.Text.Encoding]::UTF8.GetBytes("404 Not Found: $relPath")
        $response.ContentLength64 = $msg.Length
        $response.OutputStream.Write($msg, 0, $msg.Length)
        $response.OutputStream.Close()
    }
}
