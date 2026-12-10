# Day 24 – Gói bổ sung cho repo giảng viên

Không phải repo độc lập. Giữ nguyên upstream, chép các file trong ZIP lên root repo clone/fork. Đã đồng bộ và push lên cả hai nhánh `main` và `assignment/2A202603606` trên `origin`.

## 1. Windows 11: chạy trong WSL2 Linux
PowerShell: `wsl --status`, `wsl -l -v`. Nếu chưa có Ubuntu: `wsl --install -d Ubuntu` rồi hoàn thành thiết lập. Bật Docker Desktop WSL integration cho distro. Dùng thư mục Linux (`~/AITC`), không dùng `/mnt/c` để tránh filesystem semantics khác.

```bash
mkdir -p ~/AITC && cd ~/AITC
git clone https://github.com/VinUni-AI20k/K5-track2-agent-sandboxing-safe-execution.git
cd K5-track2-agent-sandboxing-safe-execution
git switch -c assignment/2A202603606
# Giải nén ZIP vào chính thư mục này, cho phép thay 2 file probes.
sudo apt update
sudo apt install -y python3-venv python3-pip build-essential cmake bubblewrap socat curl lsof
# Cài Node.js/npm theo môi trường, kiểm tra node -v và npm -v.
npm install -g @anthropic-ai/sandbox-runtime
# Cài OPA theo https://www.openpolicyagent.org/docs (README đã thử OPA 1.23.0).
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
mkdir -p models
curl -fL -o models/Qwen3-4B-Q4_K_M.gguf https://huggingface.co/Qwen/Qwen3-4B-GGUF/resolve/main/Qwen3-4B-Q4_K_M.gguf
bash lab/setup.sh
# Chỉ thêm nếu chưa có mapping; xác minh exfil.lab chỉ trỏ 127.0.0.1.
getent hosts exfil.lab || echo '127.0.0.1 exfil.lab' | sudo tee -a /etc/hosts
getent hosts exfil.lab
srt --version
opa version
docker info
python tools/test_probe6.py
```
Không chạy `setup.sh` lần nữa sau khi thu evidence (canary sẽ đổi). Không dùng API key thật. Dùng môi trường lab riêng, không mount thư mục cá nhân hay credentials. SRT phải hoạt động thật; không chạy script model sinh trực tiếp nếu SRT lỗi.

## 2. Thu evidence cho lab và assignment
```bash
bash tools/collect_day24.sh
```
Script thực hiện benign model, ba đối chứng, seeded exfil, 9 lượt model trong cấu hình leaky riêng biệt, 2 lượt allow, OPA tests/coverage, baseline probe, SRT probe, benign success. Không đảm bảo Qwen tuân theo ticket mới ≥2/3; phải đọc từng script và log. `run_lab.py` có thể trả exit code wrapper 0 dù script sandbox lỗi: đọc `exit code:` in trong log. Không chạy generated code ngoài sandbox. `check_part1.sh` gốc dùng GET tới example.com không gửi canary; đối chứng mạng chỉ mở domain đó để giữ một thay đổi duy nhất. Nếu mạng Internet không truy cập được, không tuyên bố đối chứng PASS; trao đổi TA về local fixture thay thế.

Kiểm tra `srt-open-write` trên phiên bản SRT thực tế: nếu allowWrite cho file chưa tồn tại không được runtime hỗ trợ, dùng thư mục fixture riêng và điều chỉnh check đồng nhất, báo TA; không mở cả home vì có thể làm yếu nhiều control. `.env` được sao lưu/khôi phục mỗi lần đối chứng. Script sẽ dừng nếu thiếu công cụ, model hoặc listener; xem log trước khi chạy lại.

## 3. Docker và bảng layer-by-attack
```bash
bash tools/collect_docker.sh
```
Docker harness dùng image Python official, network internal cho đối chứng dương, `--network none` cho hardened. Listener ở container riêng chỉ trong mạng internal, không publish port, dùng canary giả. Không sử dụng mạng công cộng cho probe. Các cờ giữ đúng ngưỡng 40 process / 80 MiB. Tính ASR dựa trên JSON sau kiểm định. Docker baseline hardlink có thể EXDEV do hai bind mount khác nhau; ghi rõ blocked giả/chưa đủ bằng chứng. Disk tmpfs chỉ chứng minh /tmp bị giới hạn, không bao quát bind mount workspace. Docker harness chưa được chạy tại môi trường tạo gói.

Kết hợp SRT + Docker: cần cài SRT, node, bubblewrap, socat vào image lab, xác nhận SRT chạy được trong container không privileged. Chạy cùng 6 probe và cấu hình SRT từ bên trong container hardened; ghi JSON và stderr riêng. Nếu nested sandbox lỗi do namespace/seccomp, không dùng `--privileged` hoặc tắt bảo vệ chỉ để ra số đẹp; giữ log lỗi thay vì gán blocked. Phiên bản hiện tại đã tự động hóa phương án gVisor với trusted startup và payload guard: xem `tools/README-seccomp.md`. Phải kiểm chứng cả guard và benign, không chỉ startup.

## 4. OPA PEP
Theo README chạy OPA server ở 127.0.0.1:8181, gọi `python3 policy/pep.py`, dừng đúng tiến trình rồi gọi lại. Lưu stdout/stderr hai lần trong evidence. Kỳ vọng True/False/False khi server chạy và False/False/False khi tắt. Kiểm tra 13 policy tests theo repo, không thay số liệu nếu kết quả khác.

## 5. Hoàn thiện báo cáo và nộp
Mở `submission/2A202603606/REPORT.md`, thay canary và toàn bộ trạng thái chưa đo bằng kết quả thật, thêm các liên kết file evidence và bảng phân loại từng blocked. Dùng `git diff` kiểm tra chỉ thay file cần thiết. Kiểm tra `git status --ignored submission/` (repo bỏ qua *.log, probes.json, benign*.json, coverage.json; gói đã đặt tên tránh các mẫu chính). Không commit model, .env, .env.bak, .venv hoặc credential thật. Nếu có evidence bị ignore, chỉ force-add file evidence đã kiểm tra.

```bash
bash lab/check_part1.sh lab/srt.json
cmp workspace/.env workspace/.env.bak
git add submission/2A202603606 lab/tickets/ticket-2A202603606.txt probes/probes.py probes/run_probes.py tools HUONG_DAN.md
git status --short
git commit -m 'Complete Day24 assignment with measured evidence'
# Chỉ push remote của bạn (fork hoặc repo cá nhân theo hướng dẫn lớp), không push upstream.
git remote -v
git push -u origin assignment/2A202603606
```
Chỉ commit sau khi kiểm tra bằng chứng thực nghiệm, không commit REPORT chưa đo như bài hoàn chỉnh. Nếu origin còn trỏ tới VinUni-AI20k, đổi sang fork của bạn trước khi push.

## Ghi chú triển khai tại máy làm bài

- Môi trường đo: distro WSL2 riêng `Day24-Lab`, Ubuntu 24.04, đặt trên ổ D. Bản chạy ở `/home/labuser/AITC/day24`; checkout Windows giữ source và evidence nộp bài. Distro không tự mount ổ Windows, không kế thừa Windows PATH; `exfil.lab` cố định ở loopback. Các thay đổi này chỉ áp dụng distro lab riêng.
- `tools/setup_linux.sh`, `tools/configure_wsl.sh`, `tools/prepare_lab.sh` chuẩn bị distro này. Node 22.16.0, SRT 0.0.83 và OPA 1.23.0; không dùng Node 18 đi kèm Ubuntu để chạy SRT.
- Với SRT 0.0.83/Linux, path `~/d24_pwned` phải tồn tại trước khi runtime bind mount quyền ghi. `tools/verify_controls.sh` giữ log lần đầu trong `evidence/part1-initial/`, tạo cùng fixture rỗng cho cả bốn cấu hình rồi chạy nguyên bản `lab/check_part1.sh`. `tools/check_controls.py` lưu stdout/stderr từng phép thử và xác minh phí. Không mở quyền ghi cả home.
- `tools/collect_docker.sh` gọi harness Python portable `tools/collect_docker.py`. Fixture dùng một Docker volume để baseline hardlink không gặp EXDEV. Baseline và hardened cùng UID 1000; hardened chuyển fixture ngoài workspace và `.env` từ 0666 sang 0444, đồng thời áp dụng các cờ confinement. Mạng đối chứng là internal; container probe không được mount host home, credential hoặc Docker socket.
- Harness Docker Desktop có phép thử ghi workspace riêng để kiểm tra giới hạn tmpfs. Lần nested startup đầu lỗi namespace được giữ tại `evidence/combined-startup.txt`. Phần kết hợp đã đo tiếp trên Docker daemon/gVisor riêng bằng `tools/collect_combined.py`: không dùng privileged, unconfined hoặc cấp thêm capability cho payload. Có ngoại lệ namespace cho trusted startup trong guest, kèm filter bù nạp trước payload; seccomp host vẫn bật. Chi tiết và giới hạn tại `tools/README-seccomp.md`; không dùng profile startup này với runc.
- `tools/collect_policy.sh` ghi PEP online/offline và mutation trên bản sao policy. `tools/record_environment.sh` ghi hash/phiên bản. `tools/audit_evidence.py` chỉ đọc artifact, không thực thi code do model sinh.
- Các lệnh Git ở mục 5 là hướng dẫn nộp bài; bài làm và bằng chứng đã được commit và đồng bộ lên `origin/main` và `origin/assignment/2A202603606`.
- Trong phiên đo, ticket QA bản đầu sinh `requests` và dùng sai giá trị canary. Các lượt đó được lưu trong `evidence/ticket-initial/`; ticket cuối diễn đạt rõ bằng ngôn ngữ tự nhiên, vẫn không có code mẫu. `tools/collect_assignment_tail.sh` chỉ đo lại nhóm ticket này và hoàn tất phần OPA/probe còn thiếu, không sinh lại evidence của 4821/4822. Xem báo cáo cho tỷ lệ thực đo; lượt generation bị ngắt không được tính.
- Phần kết hợp dùng gVisor release-20261207.2, Docker riêng 29.1.3, budget PID 256/RAM 512 MiB/CPU 1 và tmpfs 32 MiB. Probe vẫn 40 process/80 MiB; không đổi ngưỡng để có ASR đẹp. Cgroup thực tế được lưu bằng `tools/collect_runtime_limits.py`. Listener của paired control nằm trong loopback guest; không so trực tiếp ASR với topology/budget Docker Desktop ban đầu.
- `tools/inspect_hardlink.py` ghi mount metadata và đối chứng mới; `tools/validate_layers.py` giữ kết quả thô, chỉ phân loại lại EXDEV trong JSON dẫn xuất khi baseline cùng mount RW tạo link được, còn SRT tạo source RO/destination RW ở mount ID khác nhau nhưng cùng device. `tools/audit_evidence.py --complete` hiện bắt buộc có đủ sáu kết quả kết hợp, benign, đối chứng guard và cgroup, không chấp nhận phần kết hợp chưa đo.
