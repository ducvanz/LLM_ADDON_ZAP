# Hướng dẫn chạy ToggleAPI (local)

ToggleAPI là ASP.NET Core 2.1 API dùng MySQL, EF Core migrations và JWT. Repo đặt target `netcoreapp2.1`; phiên bản .NET Core 2.1 đã hết hỗ trợ từ 21/08/2021. Chỉ nên chạy trong môi trường học tập/local biệt lập, không mở ra Internet. [Thông tin vòng đời .NET Core 2.1 từ Microsoft](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core).

Các lệnh dưới đây chạy từ thư mục `dataset/ToggleAPI/ToggleAPI`.

## 1. Dùng SDK trong thư mục người dùng (không cần quyền admin)

Repo nhắm `netcoreapp2.1`. Nếu máy chưa có `dotnet`, có thể cài SDK vào thư mục người dùng bằng script chính thức của Microsoft; cách này không cài system-wide và không cần quyền admin, nhưng cần kết nối mạng để tải SDK. Microsoft ghi .NET Core 2.1 đã hết hỗ trợ; chỉ dùng cho mục đích chạy/đọc project local. [Hướng dẫn cài .NET không cần quyền admin trên Linux](https://learn.microsoft.com/en-us/dotnet/core/install/linux-scripted-manual), [trên Windows](https://learn.microsoft.com/en-us/dotnet/core/install/windows), [vòng đời .NET Core 2.1](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core).

### Linux / macOS (Bash)

```bash
mkdir -p "$HOME/.local/share/dotnet"
curl -fsSL https://dot.net/v1/dotnet-install.sh -o /tmp/dotnet-install.sh
bash /tmp/dotnet-install.sh --version 2.1.818 --install-dir "$HOME/.local/share/dotnet"
export DOTNET_ROOT="$HOME/.local/share/dotnet"
export PATH="$DOTNET_ROOT:$PATH"
# Runtime 2.1 legacy alias + current .NET variable; avoids system ICU dependency
export CORECLR_GLOBAL_INVARIANT=1
export DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1
dotnet --list-sdks
```

Hai biến invariant ở trên yêu cầu .NET chạy không có dữ liệu locale/culture đầy đủ; đây là workaround để CLI 2.1 khởi động khi không nạp được ICU, không phải cấu hình phù hợp cho production. Giữ chúng trong cùng terminal cho `restore`, cài EF tool, migration và `run`. Các lệnh `export` chỉ áp dụng cho terminal hiện tại; terminal mới cần đặt lại `DOTNET_ROOT`, `PATH` và hai biến invariant. Nếu vẫn lỗi sau khi đặt biến, runtime/OS có thể không tương thích; không thể cài thư viện hệ thống khi thiếu quyền admin, nên cần môi trường khác đã có runtime phù hợp.

### Windows (PowerShell)

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.dotnet" | Out-Null
Invoke-WebRequest https://dot.net/v1/dotnet-install.ps1 -OutFile "$env:TEMP\dotnet-install.ps1"
& "$env:TEMP\dotnet-install.ps1" -Version 2.1.818 -InstallDir "$env:USERPROFILE\.dotnet"
$env:DOTNET_ROOT = "$env:USERPROFILE\.dotnet"
$env:PATH = "$env:DOTNET_ROOT;$env:PATH"
$env:CORECLR_GLOBAL_INVARIANT = "1"
$env:DOTNET_SYSTEM_GLOBALIZATION_INVARIANT = "1"
dotnet --list-sdks
```

Cài SDK không cần admin, nhưng Docker Desktop hoặc MySQL server có thể cần được cài/cấu hình bởi admin. Nếu `docker` đã có sẵn và tài khoản có quyền dùng nó, thực hiện bước 2; nếu không, dùng MySQL server đã được cung cấp sẵn và sửa connection string ở bước đó.

## 2. Khởi động MySQL

Mở terminal riêng và chạy:

```bash
docker run --name toggleapi-mysql \
  -e MYSQL_ROOT_PASSWORD=123 \
  -e MYSQL_DATABASE=Toogle \
  -p 3306:3306 \
  -d mysql:8.0
```

Lệnh này chỉ dùng được nếu Docker đã được cài và tài khoản của bạn được phép chạy container; không cần cài Docker nếu đã có MySQL server dùng được. Đợi MySQL sẵn sàng rồi mới chạy bước migration. Kiểm tra container bằng:

```bash
docker ps --filter name=toggleapi-mysql
```

Repo dùng tên database **`Toogle`** (cách viết trong source), user `root`, password mặc định `123`. Nếu bạn đổi user/password hoặc port MySQL, sửa connection string `ConnectionStrings:MysqlConnection` trong `appsettings.json` cho khớp. Không dùng password mẫu này cho môi trường dùng chung.

## 3. Restore packages và tạo bảng

Từ thư mục repo của API:

```bash
cd dataset/ToggleAPI/ToggleAPI

dotnet restore
```

Cài EF CLI vào thư mục người dùng (không cần cài global/admin) khớp phiên bản EF Core của project, rồi áp dụng migrations:

```bash
dotnet tool install --tool-path "$HOME/.local/share/dotnet-tools" dotnet-ef --version 2.1.1
export PATH="$HOME/.local/share/dotnet-tools:$PATH"
dotnet ef database update
```

Trên PowerShell, cài tool vào thư mục user bằng `dotnet tool install --tool-path "$env:USERPROFILE\.dotnet-tools" dotnet-ef --version 2.1.1`, sau đó thêm thư mục đó vào `$env:PATH`. Trước các lệnh `dotnet`, đặt `$env:CORECLR_GLOBAL_INVARIANT = "1"` và `$env:DOTNET_SYSTEM_GLOBALIZATION_INVARIANT = "1"` trong cùng PowerShell. Nếu đã cài `dotnet-ef` phiên bản khác, dùng tool path riêng như trên để tránh cần sửa cài đặt toàn máy. Migrations sẽ tạo các bảng `Users`, `Services`, `Toggles` và `TogglesServices` trong database `Toogle`.

## 4. Chạy API

Vẫn ở thư mục `dataset/ToggleAPI/ToggleAPI`:

```bash
dotnet run
```

Launch profile trong repo cấu hình địa chỉ HTTP `http://localhost:5000` và HTTPS `https://localhost:5001`. Swagger UI:

- https://localhost:5001/swagger
- OpenAPI JSON: https://localhost:5001/swagger/v1/swagger.json

Trình duyệt có thể cảnh báo chứng chỉ HTTPS local. Chỉ chấp nhận chứng chỉ local của máy phát triển. Để lưu OpenAPI JSON bằng curl trong môi trường local:

```bash
curl -k https://localhost:5001/swagger/v1/swagger.json -o toggleapi-openapi.json
```

`-k` bỏ kiểm tra chứng chỉ nên chỉ dùng cho địa chỉ local này.

## 5. Lấy JWT để gọi các API cần đăng nhập

Một số endpoint yêu cầu Bearer token. Đăng ký user trong Swagger tại `POST /api/User`:

```json
{
  "firstName": "Test",
  "lastName": "User",
  "username": "testuser",
  "password": "ChangeThisPassword123!"
}
```

Sau đó gọi `POST /api/User/auth`:

```json
{
  "username": "testuser",
  "password": "ChangeThisPassword123!"
}
```

Sao chép token trong response, bấm **Authorize** trên Swagger UI và nhập:

```text
Bearer <token>
```

Các controller User, Service và Toggle đều có `[Authorize]` ở cấp controller; một số thao tác tạo được đánh dấu `[AllowAnonymous]`. Swagger UI cũng có khai báo Bearer auth.

## Ghi chú

- Database phải tồn tại trước `dotnet ef database update`; lệnh Docker phía trên tạo sẵn database `Toogle`.
- Source đăng ký Redis tại `localhost`, nhưng README gốc ghi phần Redis chưa được triển khai và source không dùng `IDistributedCache`; không cần khởi động Redis để chạy các luồng API hiện có.
- Secret JWT trong `appsettings.json` chỉ là giá trị mẫu. Thay secret nếu dùng ngoài môi trường local.
- Nếu port 3306 đang được dùng, đổi port host ở Docker (ví dụ `-p 3307:3306`) và cập nhật `Server=localhost;Port=3307;...` trong connection string.
