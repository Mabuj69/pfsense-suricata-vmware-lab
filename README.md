# Phân tích lưu lượng với Suricata và pfSense trên VMware Workstation

Hai máy Ubuntu ở hai mạng riêng trao đổi dữ liệu qua pfSense. Suricata theo dõi cổng LAN của pfSense ở chế độ IDS. Bài tập giúp bạn trả lời ba câu hỏi khi thấy cảnh báo. Gói nào khớp luật? Máy đích có trả lời không? Dữ liệu đủ để kết luận điều gì?

**Thực hành ngay** · Mở [PCAP chính](pcap/lab-sample-synthetic.pcap) và [PCAP đối chứng](pcap/http-control-synthetic.pcap) trong Wireshark. So sánh hai yêu cầu HTTP với [bốn luật Suricata](rules/lab.rules) và bảng phân tích bên dưới.

**Phạm vi bằng chứng** · Hai PCAP do [Python tạo ngoại tuyến](tools/generate_sample_pcap.py). Số khung trong bảng được đọc từ các tệp này. Cấu hình VMware là phương án triển khai. Repo chưa có bản bắt gói trực tiếp từ máy ảo.

## Đọc cảnh báo theo SID

SID là mã của luật. Mỗi dòng dưới đây giải thích điều kiện khớp trên PCAP chính gồm 28 khung. Khung chứa dữ liệu HTTP và khung Suricata ghi trong `pcap_cnt` có thể khác nhau do quá trình ghép luồng TCP.

| SID và phiên bản | Bằng chứng trong PCAP chính | Cách diễn giải |
| --- | --- | --- |
| `1000001` rev 1 | Khung 1 là ICMP Echo Request, type 8, code 0. Khung 2 là Echo Reply. | Luật nhận ra yêu cầu từ A. Khung 2 xác nhận B đã trả lời. Nếu chỉ có cảnh báo, chưa thể kết luận ping thành công. |
| `1000002` rev 1 | Khung 18 chứa `GET /ids-lab.txt`. Khung 20 trả về `200 OK`. | Luật yêu cầu đúng phương thức GET và URI đã chuẩn hóa dài 12 byte. Dùng phản hồi cùng luồng để xác nhận kết quả. |
| `1000003` rev 1 | Bảy gói SYN từ A ở khung 3, 5, 7, 9, 13, 15 và 22 nằm trong 1,9 giây. | Luật đếm theo IP nguồn. Sau 4 SYN trong 10 giây, ba SYN tiếp theo vượt ngưỡng. Hai SYN cuối mở kết nối HTTP. Cảnh báo có thể do ứng dụng kết nối lại và chưa đủ để kết luận có tấn công. |
| `1000004` rev 2 | Khung 18 và 25 chứa GET tới TCP/8000. Khung 20 và 27 trả về `200 OK`. | Luật này chấp nhận mọi đường dẫn. GET đầu khớp cả hai luật HTTP, GET `/` chỉ khớp luật này. Hai cảnh báo có thể cùng mô tả một giao dịch. |

**Mẫu đối chứng** gồm 7 khung, một kết nối TCP và một `GET /` tại khung 4. Phản hồi ở khung 6. Chỉ SID `1000004` được kỳ vọng xuất hiện. Nếu cả hai luật HTTP cùng báo, hãy kiểm tra lại URI và phiên bản luật đã nạp.

Trong Wireshark, dùng `icmp`, `tcp.flags.syn == 1 && tcp.flags.ack == 0`, `http.request` hoặc `http.response` để đối chiếu từng nhóm. Nếu Wireshark chưa nhận dạng HTTP, chọn một gói TCP/8000 rồi chọn **Analyze > Decode As > HTTP**. Lọc theo `tcp.stream` để ghép đúng cặp yêu cầu và phản hồi.

## Bố trí ba máy ảo

```text
Ubuntu Desktop A                      Ubuntu Server B
192.168.10.10                         192.168.20.20:8000
      | VMnet1                              | VMnet2
      |                                     |
 LAN 192.168.10.1 --- pfSense --- OPT1 192.168.20.1
     Suricata IDS        |
                       WAN
                  VMnet8 (NAT)
```

| Máy | Mạng VMware | Địa chỉ IPv4 | Gateway |
| --- | --- | --- | --- |
| pfSense WAN | NAT, thường là VMnet8 | DHCP | VMware NAT |
| pfSense LAN | Custom, VMnet1 | `192.168.10.1/24` | Để trống |
| pfSense OPT1 | Custom, VMnet2 | `192.168.20.1/24` | Để trống |
| Ubuntu Desktop A | Custom, VMnet1 | `192.168.10.10/24` | `192.168.10.1` |
| Ubuntu Server B | Custom, VMnet2 | `192.168.20.20/24` | `192.168.20.1` |

### 1. Kiểm tra VMware Workstation

1. Với VM ở trạng thái **Suspended**, dùng **Resume** để kiểm tra cấu hình hiện có. Nếu cần thay card mạng, hãy tắt máy đúng cách từ hệ điều hành khách. Giữ nguyên tệp trạng thái và tệp khóa.
2. Mở **Edit > Virtual Network Editor**. Xác nhận VMnet1 và VMnet2 là hai mạng **Host-only** riêng. Kiểm tra subnet, DHCP và địa chỉ adapter của Windows trước khi thay đổi. VMnet8, mạng gia đình và VPN cần dùng dải khác hai mạng lab.
3. Nếu VMnet đang phục vụ máy khác, giữ nguyên cấu hình dùng chung và chọn hai VMnet riêng còn trống cho lab. Với mạng riêng mới, dùng subnet theo bảng, tắt DHCP VMware và bỏ chọn **Connect a host virtual adapter** để tránh tranh địa chỉ `.1`. Giữ các máy ngoài bài tập tách khỏi cả hai mạng.
4. Trong **VM > Settings**, kiểm tra từng **Network Adapter** của pfSense. Ghi lại địa chỉ MAC ở **Advanced** và mạng tương ứng. A và B mỗi máy chỉ cần một card mạng. Bật **Connect at power on**. Tránh dùng Bridged.
5. Nếu thiếu A, chọn **File > New Virtual Machine > Typical**, chọn ISO Ubuntu Desktop 24.04, đặt tên `Ubuntu-Client`. Gợi ý 2 vCPU, 4 GB RAM, đĩa 30 GB. Trước lần khởi động đầu, chọn **Customize Hardware > Network Adapter > Custom > VMnet1**. Hoàn tất cài đặt Ubuntu. Giữ lại pfSense và B nếu đã có sẵn.

Nếu cả A và B cùng nối một VMnet và cùng subnet, chúng có thể trao đổi trực tiếp. Khi đó IDS trên pfSense có thể bỏ lỡ gói tin.

### 2. Xác nhận đường đi qua pfSense

1. Ở console pfSense, đối chiếu MAC với tên cổng. Chỉ dùng **Assign Interfaces** nếu gán sai. Dùng **Set interface(s) IP address** khi cần sửa IP. Đặt LAN theo bảng và giữ console mở trong lúc thay đổi. Nếu đã có cấu hình, sao lưu trước khi sửa.
2. Trên A, mở **Settings > Network > Wired > IPv4 > Manual**. Điền IP, netmask `255.255.255.0` và gateway theo bảng. Kết nối lại rồi truy cập `https://192.168.10.1` từ A. Xác minh đây là giao diện pfSense của lab.
3. Tại **Interfaces > Assignments**, kiểm tra OPT1. Nếu thiếu, thêm card của VMnet2. Vào **Interfaces > OPT1**, bật interface và chọn **Static IPv4** theo bảng. Để trống upstream gateway trên cả hai cổng nội bộ. Giữ định tuyến trực tiếp giữa LAN và OPT1.
4. Từ console B, chạy `ip -br link` và `sudo netplan get`. Sao lưu tệp Netplan đang quản lý card VMnet2 trước khi sửa. Thay `ens33` bằng tên thật trong đoạn mẫu sau. Chỉ sửa phần dành cho card đó để tránh khai báo trùng.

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

Chạy `sudo netplan try` từ console B. Xác nhận khi địa chỉ đúng. Trên B, `ip route get 192.168.10.10` cần hiển thị `via 192.168.20.1`. Trên A, `ip route get 192.168.20.20` cần hiển thị `via 192.168.10.1`.

### 3. Giới hạn lưu lượng và bật IDS

Trong **Firewall > Rules > LAN**, thêm các luật IPv4 sau theo thứ tự từ trên xuống. Đặt chúng trước luật mặc định cho phép toàn bộ lưu lượng từ LAN. Giữ quyền quản trị pfSense từ A và giữ chức năng anti-lockout.

| Thứ tự | Hành động | Nguồn | Đích | Giao thức |
| --- | --- | --- | --- | --- |
| 1 | Pass | `192.168.10.10` | `192.168.20.20` | ICMP Echo request |
| 2 | Pass | `192.168.10.10` | `192.168.20.20` | TCP, cổng đích 8000 |
| 3 | Block + Log | LAN net | OPT1 net | IPv4 còn lại |

Bấm **Apply Changes**. pfSense theo dõi trạng thái nên gói trả lời của kết nối đã cho phép có thể quay về A. Không mở cổng WAN hay tạo port forward. Với lab riêng, giữ mặc định chặn kết nối mới từ OPT1 và kiểm tra các luật rộng có sẵn. Kiểm tra cả IPv6 nếu bạn bật giao thức này.

1. Cho pfSense truy cập kho gói qua WAN NAT khi cài đặt. Vào **System > Package Manager > Available Packages**, tìm và cài `suricata`.
2. Mở **Services > Suricata > Interfaces**, thêm instance trên **LAN**. Chọn chế độ chỉ cảnh báo, tắt **Block Offenders** và chế độ chặn inline. Bật EVE JSON, gồm sự kiện `alert`, nếu phiên bản gói hỗ trợ.
3. Trong phần **LAN Rules**, chọn nhóm custom rules và dán nội dung [lab.rules](rules/lab.rules). Tên tab có thể thay đổi theo phiên bản. Nếu đổi IP lab, sửa địa chỉ A và B trong cả bốn luật triển khai. Giữ bản gốc trong repo để chạy PCAP tổng hợp.
4. Lưu, áp dụng rồi khởi động instance LAN. Kiểm tra trạng thái chạy và nhật ký nạp luật. Xác nhận đủ bốn SID. Dùng một instance trên LAN để tránh đếm hai lần cùng luồng qua hai cổng.

### 4. Bắt gói và tạo lưu lượng

Trên B, tạo thư mục tạm chỉ chứa nội dung thử nghiệm. Nếu UFW đang bật và chặn dịch vụ, chỉ cho phép TCP/8000 từ A tới IP của B theo quy tắc IPv4 ở trên.

```bash
www=$(mktemp -d)
printf 'Suricata VMware lab\n' > "$www/ids-lab.txt"
printf 'Lab HTTP response\n' > "$www/index.html"
python3 -m http.server 8000 --bind 192.168.20.20 --directory "$www"
```

Giữ terminal B mở. Trên pfSense, vào **Diagnostics > Packet Capture**, chọn **LAN**, độ dài gói `0` và giới hạn 200 gói. Đặt bộ lọc theo host B `192.168.20.20`. Nếu giao diện hỗ trợ biểu thức BPF, dùng `host 192.168.10.10 and host 192.168.20.20`. Bấm **Start** trước khi gửi yêu cầu để thu cả phần bắt tay TCP.

Trên A, chạy các lệnh sau trong terminal có `curl`. Kiểm tra một Echo Reply và hai phản hồi HTTP 200. Để thử ngưỡng SYN, nhóm lệnh cuối tạo sáu kết nối HTTP riêng tới cùng trang chủ của B.

```bash
ping -c 1 192.168.20.20
curl --noproxy '*' -i http://192.168.20.20:8000/ids-lab.txt
curl --noproxy '*' -i http://192.168.20.20:8000/
sleep 11
for i in 1 2 3 4 5 6; do
  curl --noproxy '*' -fsS --max-time 2 http://192.168.20.20:8000/
done
```

Bấm **Stop** và tải PCAP về A. Dừng máy chủ thử nghiệm bằng **Ctrl+C** trên B. Gỡ ngoại lệ tạm trên UFW nếu đã thêm. Lưu lượng trực tiếp có số kết nối và số khung khác PCAP chính. Một số gói trong mẫu tổng hợp minh họa điều kiện của luật và có thể bị chính sách firewall trong lab chặn.

### 5. Đối chiếu nhật ký

Trong **Services > Suricata > Alerts**, lọc theo instance LAN và SID. Đối chiếu `timestamp`, `src_ip`, `dest_ip`, cổng TCP và `alert.signature_id` với Wireshark. So sánh cùng múi giờ. Nếu có EVE, dùng thêm `flow_id` để nhóm các dòng cùng phiên.

| Dấu hiệu | Kiểm tra tiếp |
| --- | --- |
| Không thấy gói trên LAN | Kiểm tra mạng của từng VM, địa chỉ MAC, gateway, interface bắt gói và bộ lọc. |
| Có SYN nhưng không có phản hồi | Xem log firewall, đường về trên B, UFW và tiến trình HTTP đang lắng nghe tại IP của B. |
| Có HTTP 200 nhưng thiếu cảnh báo | Xác nhận instance đang chạy, IP trong luật, SID đã nạp và thời điểm bắt đầu phiên TCP. |
| Thiếu SID `1000003` | Đếm SYN từ A trong cùng cửa sổ 10 giây. Luật `flags:S` chỉ khớp khi cờ TCP phù hợp. |

Khi viết báo cáo thực nghiệm, ghi phiên bản VMware, pfSense, Suricata, thời gian và tên interface. Với từng SID, ghi số lần quan sát, khung đối chiếu, kết luận và điều chưa xác minh. Giữ bản gốc ở máy riêng. Chỉ công bố bản đã kiểm tra và loại bỏ dữ liệu cá nhân, cookie, thông tin đăng nhập và lưu lượng quản trị.

## Chạy Suricata ngoại tuyến

Trên Ubuntu có Suricata, EVE JSON và `jq`, mở terminal tại thư mục gốc repo. Mỗi mẫu dùng một thư mục log riêng. Tùy chọn `-S` chỉ nạp bốn luật của lab. Tùy chọn `-r` đọc tệp tại chỗ, không phát gói ra mạng.

```bash
out=$(mktemp -d)
cfg=/etc/suricata/suricata.yaml
suricata -V
suricata -T -c "$cfg" -S "$PWD/rules/lab.rules" -l "$out"
for sample in lab-sample http-control; do
  mkdir "$out/$sample"
  suricata --runmode single -c "$cfg" -S "$PWD/rules/lab.rules" \
    -r "pcap/$sample-synthetic.pcap" -l "$out/$sample"
  echo "$sample"
  jq -r 'select(.event_type=="alert") | [.timestamp,.alert.signature_id,.pcap_cnt,.src_ip,.dest_ip] | @tsv' "$out/$sample/eve.json"
done
```

Để tạo lại hai PCAP, chạy `python3 tools/generate_sample_pcap.py` với Python 3.9 trở lên. Script ghi đè đúng hai tệp mẫu. Lưu tệp bắt trực tiếp dưới tên riêng.

## Tài liệu tham khảo

- [Netgate, cách pfSense xử lý luật firewall](https://docs.netgate.com/pfsense/en/latest/firewall/rule-methodology.html)
- [Netgate, bắt gói trong giao diện web](https://docs.netgate.com/pfsense/en/latest/diagnostics/packetcapture/webgui.html)
- [Suricata, từ khóa HTTP](https://docs.suricata.io/en/latest/rules/http-keywords.html)
- [Suricata, ngưỡng cảnh báo](https://docs.suricata.io/en/latest/rules/thresholding.html)
