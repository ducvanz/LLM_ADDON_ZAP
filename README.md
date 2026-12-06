# LLM Scan for OWASP ZAP

> Add-on hỗ trợ phân tích API từ đặc tả OpenAPI, dùng mô hình ngôn ngữ lớn (LLM) để tạo các luồng request kiểm tra, gửi chúng qua OWASP ZAP và xác minh kết quả.

## Thông tin khóa luận

- **Tên đề tài/sản phẩm:** LLM Scan – add-on hỗ trợ quét API bằng LLM trên OWASP ZAP
- **Tác giả:** Mai Đức Văn
- **Mã sinh viên:** 23021746
- **Nền tảng:** OWASP ZAP 2.17.0 trở lên theo cấu hình add-on hiện tại
- **Trạng thái add-on:** Alpha

## 1. Chức năng chính

LLM Scan nhận file OpenAPI và URL của ứng dụng cần kiểm tra. Add-on rút gọn đặc tả API, gửi thông tin phù hợp đến LLM để đề xuất các kịch bản request, sau đó thực thi request qua ZAP. Traffic được đưa vào History/Sites Tree của ZAP; kết quả đã xác minh có thể được tạo thành cảnh báo.

Các chức năng chính:

- **Kiểm tra BOLA** (Broken Object Level Authorization): tạo kịch bản có nhiều danh tính người dùng để kiểm tra quyền truy cập đối tượng của người khác.
- **Kiểm tra Mass Assignment:** thử gửi thêm thuộc tính vào request ghi và kiểm tra phản hồi/đọc lại để xem API có chấp nhận thuộc tính đó không.
- **Reconnaissance và baseline:** nhận diện các luồng đăng ký/đăng nhập có thể dùng, thu token/ID và ghi nhận phản hồi nền cho các bước sau.
- **Xác thực tùy chọn:** dùng header/token có sẵn hoặc đăng nhập bằng lệnh curl; có thể lấy bearer token hay cookie từ phản hồi đăng nhập.
- **Xác minh nhiều bước:** kết hợp tiêu chí response, phân tích echo và lời gọi LLM xác minh để tránh chỉ dựa trên phỏng đoán của mô hình.
- **Tích hợp ZAP:** lưu request/response trong History và tạo alert khi đủ bằng chứng; có giao diện theo dõi cache và memo trong lúc scan.
- **Nhiều cấu hình LLM:** cấu hình endpoint tương thích OpenAI, model và API key; các lần gọi có thể xoay vòng giữa các cấu hình.

> Chỉ chạy scan trên ứng dụng bạn sở hữu hoặc được cho phép kiểm tra. Các kịch bản có thể gửi request làm thay đổi dữ liệu, như tạo hoặc cập nhật tài khoản/đối tượng.

## 2. Cài add-on vào ZAP

Có hai cách cài đặt.

### Cách 1 – Dùng file .zap đã build sẵn trong thư mục build

Trong repo hiện tại, file add-on đã build nằm tại:

~~~text
build/zapAddOn/bin/llmscan-alpha-0.0.1.zap
~~~

Trong ZAP, chọn **File → Load Add-on File...**, chọn file .zap ở trên và làm theo hướng dẫn để cài đặt. Nếu ZAP yêu cầu dependency, cài các add-on được yêu cầu (hiện cấu hình khai báo commonlib và reports). Khởi động lại ZAP nếu được yêu cầu.

Nếu file không có hoặc muốn lấy bản mới nhất từ mã nguồn, dùng Cách 2 để build lại.

### Cách 2 – Tải zap-extensions và build add-on

Mã nguồn add-on nằm trong repo chính thức [zaproxy/zap-extensions trên GitHub](https://github.com/zaproxy/zap-extensions). Repo này chứa nhiều add-on của ZAP; thư mục của dự án là addOns/llmscan.

Yêu cầu build:

- Git
- JDK 17
- Kết nối mạng trong lần đầu Gradle tải các dependency

Trên Windows, mở PowerShell hoặc Command Prompt tại thư mục làm việc, rồi chạy:

~~~powershell
git clone https://github.com/zaproxy/zap-extensions.git
cd zap-extensions
.\gradlew.bat :addOns:llmscan:build
~~~

Nếu đã tải repo, chỉ cần mở terminal tại thư mục gốc zap-extensions và chạy lệnh Gradle cuối cùng. Không chạy lệnh từ bên trong addOns/llmscan, vì Gradle wrapper và cấu hình multi-project nằm ở thư mục gốc.

Sau khi build thành công, lấy file .zap tại:

~~~text
addOns/llmscan/build/zapAddOn/bin/llmscan-alpha-0.0.1.zap
~~~

Mở ZAP và cài file này bằng **File → Load Add-on File...**. Cấu hình phiên bản trong llmscan.gradle.kts có thể thay đổi; nếu tên file khác, tìm file *.zap trong addOns/llmscan/build/zapAddOn/bin/.

Tham khảo hướng dẫn build chính thức của ZAP: [Quick Start Guide to Building ZAP](https://www.zaproxy.org/docs/developer/quick-start-build/).

## 3. Cấu hình API LLM

Sau khi cài add-on:

1. Mở **Tools → Options → LLM Scan** trong ZAP.
2. Thêm ít nhất một cấu hình LLM gồm:
   - **API endpoint:** endpoint chat completions tương thích OpenAI, thường kết thúc bằng /chat/completions.
   - **Model:** tên model mà endpoint hỗ trợ.
   - **API key:** key được dịch vụ LLM cấp.
3. Có thể thêm nhiều cấu hình. Add-on xoay vòng các lần gọi giữa các API đã cấu hình.
4. Đặt thời gian chờ request phù hợp với dịch vụ và model.
5. Lưu cấu hình.

Không ghi API key vào README hoặc commit key lên Git. Cấu hình endpoint/model/key cụ thể phụ thuộc nhà cung cấp LLM đang sử dụng.

## 4. Chạy một lượt quét

1. Đảm bảo ZAP đã cài add-on và đã cấu hình ít nhất một LLM API hợp lệ.
2. Trong ZAP, chọn **Import → Import OpenAPI with LLM Security Scan...**.
3. Chọn file đặc tả OpenAPI của API cần kiểm tra.
4. Nhập **Target URL** – địa chỉ gốc của ứng dụng đang chạy, ví dụ http://localhost:8080.
5. Chọn loại kiểm tra:
   - **BOLA (Broken Object Level Authorization)**
   - **Mass Assignment**
6. Nếu API yêu cầu đăng nhập, chọn một phương thức xác thực:
   - **Header(s) / token:** nhập mỗi dòng theo dạng `Tên-Header: Giá-trị`, ví dụ `Authorization: Bearer <token>` hoặc `x-api-key: <key>`.
   - **Login curl + sample response:** nhập lệnh curl đăng nhập và phản hồi mẫu để add-on xác định vị trí token. Nếu hệ thống dùng cookie, add-on có thể lấy cookie từ phản hồi Set-Cookie.
   - **None:** dùng khi endpoint có thể truy cập không cần xác thực.
7. Bắt đầu scan. Theo dõi tiến trình trong Output/monitor; có thể dùng các nút điều khiển của dialog nếu cần tạm dừng hoặc dừng.
8. Xem request/response trong **History** hoặc **Sites Tree** và xem các phát hiện đã được xác nhận trong tab **Alerts**.

Nên thử trước với môi trường kiểm thử và dữ liệu có thể khôi phục. LLM Scan gửi request thực đến target; một số request có thể tạo hoặc sửa tài khoản và dữ liệu.

## 5. Gọi qua ZAP API

Add-on cũng đăng ký API action llmscan.importFile, cho phép automation/script gọi chức năng import và scan. Các tham số bắt buộc là đường dẫn file OpenAPI (file) và targetUrl; có thể truyền vulnerability, authHeaders, loginCurl và loginSample. Xem danh sách endpoint API của ZAP sau khi add-on được cài để lấy URL gọi và định dạng tham số chính xác.

## 6. Cấu trúc dự án

~~~text
llmscan/
├── src/main/java/org/zaproxy/addon/llmscan/
│   ├── api/        # API action cho automation
│   ├── alert/      # Tạo cảnh báo BOLA và Mass Assignment
│   ├── confirm/    # Matcher, verifier, báo cáo và kiến thức scan
│   ├── convert/    # Auth, cache, probe và thực thi request qua ZAP
│   ├── llm/        # Cấu hình, client, request và ngân sách LLM
│   ├── parser/     # OpenAPI, prompt output, hints và planner
│   └── parser/model/ # Mô hình request, sequence và kết quả parse
├── src/main/resources/ # Chuỗi giao diện/i18n
├── src/test/           # Unit tests
├── llmscan.gradle.kts  # Metadata, phiên bản và dependency của add-on
├── readme.md           # Hướng dẫn này
└── trithuc.md          # Mô tả các lớp Java theo pipeline
~~~

## 7. Tác giả

**Mai Đức Văn**  
Mã sinh viên: **23021746**

## Tham khảo

- [Mã nguồn zap-extensions](https://github.com/zaproxy/zap-extensions)
- [Hướng dẫn build ZAP](https://www.zaproxy.org/docs/developer/quick-start-build/)
- [Hướng dẫn cài add-on từ file .zap](https://github.com/zaproxy/zap-extensions#readme)

