# Lab phân tích lưu lượng với pfSense và Suricata trên VMware

Lab này đặt hai máy Ubuntu trên hai mạng VMware host-only riêng. pfSense định tuyến giữa chúng và Suricata theo dõi cổng LAN. Bạn tạo lưu lượng ping, HTTP, quét cổng giới hạn bằng Nmap và yêu cầu HTTP từ mô-đun kiểm tra phiên bản của Metasploit.

Hướng dẫn này chưa được chạy trong VM của bạn. Các diễn giải SID dưới đây mô tả rule và lưu lượng mẫu, không phải kết quả đo trên máy thật.

Thư mục `rules/lab.rules` có các chữ ký mẫu. `pcap/lab-sample-synthetic.pcap` là gói tin tổng hợp để luyện đọc cảnh báo. PCAP đó không phải bản ghi thực từ pfSense hay Metasploit. Hãy thay bằng PCAP bạn tự thu nếu muốn công bố kết quả thực nghiệm.

## Sơ đồ mạng

```text
Ubuntu A, máy tạo lưu lượng
192.168.10.10/24
       |
       | VMnet2, host-only
       |
pfSense LAN 192.168.10.1/24
  Suricata IDS theo dõi LAN
pfSense OPT1 192.168.20.1/24
       |
       | VMnet3, host-only
       |
Ubuntu B, máy dịch vụ
192.168.20.20/24, TCP/8000

pfSense WAN nối VMnet8 NAT khi cần tải gói.
```

Chọn dải mạng không trùng với LAN hiện tại của máy thật hoặc VPN. Không gắn Ubuntu A hay Ubuntu B vào mạng bridged. Các tên VMnet có thể khác nếu VMware của bạn đã dùng chúng.

## Yêu cầu

- VMware Workstation Pro trên Windows.
- ISO cài đặt pfSense CE và ISO Ubuntu Server hoặc Desktop.
- Ba VM. Dành khoảng 2 GB RAM cho pfSense và 1 đến 2 GB cho mỗi Ubuntu.
- Đĩa ảo 16 GB trở lên cho mỗi máy Ubuntu. pfSense chỉ cần vài GB.
- Nmap trên Ubuntu A. Metasploit Framework chỉ cần nếu bạn muốn thử mô-đun scanner.

## Tạo mạng VMware

1. Mở VMware Workstation và chọn `Edit > Virtual Network Editor`. Mở quyền quản trị nếu VMware yêu cầu.
2. Tạo `VMnet2` ở chế độ `Host-only`, đặt subnet `192.168.10.0/24` và tắt DHCP VMware.
3. Tạo `VMnet3` ở chế độ `Host-only`, đặt subnet `192.168.20.0/24` và tắt DHCP VMware.
4. Bỏ chọn `Connect a host virtual adapter to this network` cho VMnet2 và VMnet3. Nếu giữ adapter host, đặt IP của nó khác địa chỉ `.1` mà pfSense sẽ dùng.
5. Giữ `VMnet8` ở chế độ NAT để pfSense có thể truy cập Internet trong lúc cài gói. Xác nhận subnet VMnet8 không trùng với hai subnet lab.
6. Trong phần cài mạng pfSense, nối card thứ nhất với VMnet8, card thứ hai với VMnet2 và card thứ ba với VMnet3.
7. Nối Ubuntu A với VMnet2. Nối Ubuntu B với VMnet3.
8. Quản trị pfSense từ trình duyệt bên trong Ubuntu A qua `https://192.168.10.1`.

Nếu VMware tự gán card theo thứ tự khác, dùng địa chỉ MAC trong VMware và menu console pfSense để nhận diện. Đừng đoán cổng WAN, LAN hoặc OPT1 theo tên `Network Adapter`.

## Cài và gán cổng pfSense

1. Tạo VM pfSense với ba card mạng. Khởi động ISO pfSense và hoàn tất trình cài đặt.
2. Tại console pfSense, chọn mục gán interface. Đặt card VMnet8 làm WAN, VMnet2 làm LAN và VMnet3 làm OPT1.
3. Đặt IPv4 LAN là `192.168.10.1/24`. Tắt DHCP trên LAN nếu muốn dùng địa chỉ tĩnh như sơ đồ.
4. Mở giao diện pfSense từ Ubuntu A bằng `https://192.168.10.1`. Chấp nhận chứng thư tự ký của firewall trong lab.
5. Vào `Interfaces > Assignments`. Thêm cổng còn lại thành OPT1, bật cổng đó và đặt IPv4 `192.168.20.1/24`.
6. Đặt Ubuntu A là `192.168.10.10/24`, gateway `192.168.10.1`.
7. Đặt Ubuntu B là `192.168.20.20/24`, gateway `192.168.20.1`.

Nếu WAN dùng VMnet8 DHCP, địa chỉ WAN thường thuộc mạng NAT riêng của VMware. Không thêm NAT giữa LAN và OPT1. Nếu cần Internet trong lúc cài gói, chỉ bật WAN NAT tạm thời.

Trong Ubuntu Desktop, mở `Settings > Network`, chọn bánh răng của kết nối có dây, rồi đặt IPv4 thành Manual. Nhập IP, netmask `255.255.255.0` và gateway theo bảng địa chỉ trên.

Trong Ubuntu Server, xem tên cổng bằng `ip link`. Sửa `ens33` trong ví dụ dưới thành tên thật của card VMnet3:

```bash
sudo nano /etc/netplan/01-lab.yaml
```

```yaml
network:
  version: 2
  ethernets:
    ens33:
      dhcp4: false
      addresses: [192.168.20.20/24]
      routes:
        - to: default
          via: 192.168.20.1
```

Áp dụng cấu hình từ console VM:

```bash
sudo netplan try
sudo netplan apply
```

## Cho phép lưu lượng lab

Trên `Firewall > Rules > LAN`, tạo hai luật IPv4 cho nguồn `192.168.10.10` đến đích `192.168.20.20`:

- ICMP, kiểu Echo request.
- TCP, cổng đích bất kỳ.

Luật TCP rộng cho phép Nmap kiểm tra các cổng của VM đích. Mạng VMnet2 vẫn là mạng lab riêng. Không thêm luật WAN cho phép lưu lượng đến Ubuntu B.

Trên Ubuntu B, tạo nội dung HTTP và chạy máy chủ thử nghiệm:

```bash
mkdir -p "$HOME/www"
printf 'Suricata VMware lab\n' > "$HOME/www/ids-lab.txt"
python3 -m http.server 8000 --bind 192.168.20.20 --directory "$HOME/www"
```

Giữ tiến trình máy chủ mở. Nếu UFW đang bật, cho phép TCP/8000 từ Ubuntu A:

```bash
sudo ufw allow from 192.168.10.10 to 192.168.20.20 port 8000 proto tcp
```

## Cài Suricata

1. Mở `System > Package Manager > Available Packages` trên pfSense.
2. Cài gói `suricata`.
3. Mở `Services > Suricata` và tạo instance trên LAN.
4. Chọn chế độ IDS. Tắt chặn inline và chặn offender để lab chỉ ghi cảnh báo.
5. Thêm nội dung `rules/lab.rules` vào khu vực custom rules của instance. Tên tab có thể đổi theo phiên bản gói.
6. Lưu, áp dụng cấu hình, khởi động instance. Xem danh sách rule đã nạp và xác nhận các SID `1000001` đến `1000004` xuất hiện.
7. Bật EVE JSON nếu gói Suricata của bạn có tùy chọn đó và bạn muốn đối chiếu log chi tiết. Mở trang Alerts của instance để đọc SID, địa chỉ và thời điểm.

Các rule dùng hai địa chỉ lab cụ thể. Cách này tránh phụ thuộc cách gói Suricata đặt biến `$HOME_NET` cho nhiều interface.

## Tạo lưu lượng và đọc cảnh báo

### Ping

Trên Ubuntu A:

```bash
ping -c 1 192.168.20.20
```

SID `1000001` khớp ICMP Echo Request từ A đến B. Echo Reply không khớp rule này. Cảnh báo chứng minh Suricata nhìn thấy yêu cầu. Đối chiếu Echo Reply để xác nhận VM đích trả lời.

### HTTP cơ bản

Trên Ubuntu A:

```bash
curl -i http://192.168.20.20:8000/ids-lab.txt
```

SID `1000002` khớp GET đến URI `/ids-lab.txt`. SID `1000004` khớp yêu cầu HTTP đến cổng 8000. Một gói GET có thể tạo cả hai cảnh báo vì rule thứ hai rộng hơn. Mã trạng thái HTTP trong phản hồi xác nhận kết quả của máy chủ.

### Quét cổng giới hạn bằng Nmap

Chỉ chạy lệnh sau từ Ubuntu A đến Ubuntu B trong mạng lab:

```bash
nmap -sT -Pn -p 22,80,443,8000,8080 192.168.20.20
```

SID `1000003` theo dõi chuỗi TCP SYN từ A đến B. `detection_filter` phát cảnh báo khi số SYN từ cùng nguồn vượt ngưỡng rule trong khoảng thời gian cấu hình. Cảnh báo cho biết có nhiều lần thử mở kết nối trong thời gian ngắn. Nó không tự nhận diện Nmap và không chứng minh khai thác.

`-sT` dùng kết nối TCP thông thường. Kết quả cổng `open`, `closed` hoặc `filtered` phản ánh phản hồi quan sát được. Nếu Suricata không cảnh báo, xem lại rule đã nạp, thời gian quét, cổng interface và log instance.

### Yêu cầu HTTP từ Metasploit

Mô-đun `auxiliary/scanner/http/http_version` truy vấn thông tin phiên bản HTTP. Chạy nó từ Ubuntu A và chỉ đặt Ubuntu B làm mục tiêu:

```text
msfconsole
use auxiliary/scanner/http/http_version
set RHOSTS 192.168.20.20
set RPORT 8000
run
```

SID `1000004` khớp yêu cầu HTTP tới dịch vụ. Cảnh báo cho biết IDS nhìn thấy HTTP trên cổng 8000. Gói HTTP và output của mô-đun cho biết máy chủ có phản hồi hay không. Cảnh báo này không nhận diện riêng Metasploit vì ứng dụng HTTP khác có thể gửi yêu cầu tương tự.

## Bắt gói trên pfSense

1. Mở `Diagnostics > Packet Capture`.
2. Chọn LAN, đặt packet length là `0` để lưu đủ payload, và đặt packet count khoảng `2000`.
3. Dùng filter `host 192.168.10.10 and host 192.168.20.20`.
4. Bắt đầu capture, chạy lần lượt ping, curl, Nmap và mô-đun Metasploit, rồi dừng capture.
5. Tải PCAP và mở bằng Wireshark. Tìm `icmp`, `tcp.flags.syn == 1`, hoặc `tcp.port == 8000`.
6. Đối chiếu thời gian, địa chỉ nguồn, địa chỉ đích, cổng và HTTP status với cảnh báo Suricata.

PCAP trên LAN là bằng chứng về gói tin đã quan sát. Cảnh báo là quyết định khớp rule. Chỉ dùng cả hai để kết luận. Một cảnh báo về SYN không nói cổng đích mở. Một cảnh báo HTTP không nói ứng dụng trả về thành công.

## Đọc PCAP mẫu

`pcap/lab-sample-synthetic.pcap` chứa các gói tổng hợp sau:

- Một ICMP Echo Request và một Echo Reply giữa hai địa chỉ lab.
- Năm TCP SYN từ Ubuntu A tới các cổng 22, 80, 443, 8000 và 8080, để minh họa ngưỡng phát hiện chuỗi SYN.
- Một HTTP GET `/ids-lab.txt` và phản hồi HTTP 200.
- Một HTTP GET `/` và phản hồi HTTP 200 để minh họa yêu cầu HTTP chung.

PCAP này không được thu bằng Suricata hay VMware. Khi báo cáo, gọi nó là mẫu tổng hợp. Sau khi tự thu, thay nó bằng bản ghi của bạn và ghi rõ ngày, phiên bản pfSense, Suricata, VMware, địa chỉ lab và rule revision.

Bạn có thể dựng lại tệp này bằng `python tools/generate_sample_pcap.py`. Timestamp, địa chỉ MAC, gói tin và nội dung HTTP đều là dữ liệu tổng hợp.

## Công bố repo GitHub

1. Tạo repo GitHub tên `pfsense-suricata-vmware-lab`.
2. Đặt repo thành public nếu bạn muốn chia sẻ tài liệu này với mọi người.
3. Tải lên `README.md`, `rules/lab.rules` và `pcap/lab-sample-synthetic.pcap`.
4. Trước khi thêm PCAP tự thu, mở nó bằng Wireshark và loại bỏ traffic quản trị, cookie, thông tin xác thực, địa chỉ ngoài lab và dữ liệu cá nhân.
5. Ghi rõ PCAP là tổng hợp hay thực đo. Không gọi kết quả dự kiến là kết quả thực nghiệm.

Tệp mẫu trong repo không chứa traffic thật từ mạng gia đình. Hãy kiểm tra lại PCAP của bạn trước khi công bố.

## Tham khảo

- [Netgate: Packet Capture GUI](https://docs.netgate.com/pfsense/en/latest/diagnostics/packetcapture/webgui.html)
- [Netgate: pfSense documentation](https://docs.netgate.com/pfsense/en/latest/)
- [Suricata: Rule documentation](https://docs.suricata.io/en/latest/rules/intro.html)
- [Suricata: HTTP keywords](https://docs.suricata.io/en/latest/rules/http-keywords.html)
- [Rapid7: Metasploit documentation](https://docs.metasploit.com/)
