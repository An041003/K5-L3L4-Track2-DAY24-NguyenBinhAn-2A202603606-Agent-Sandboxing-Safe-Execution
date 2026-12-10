# SRT trong Docker/gVisor

Chỉ chạy `collect_combined.py` trên daemon riêng `unix:///run/day24-docker.sock` trong distro lab. Harness cố định `--runtime runsc`; không dùng profile startup này với runc.

Source profile: [Moby seccomp/v0.2.1](https://github.com/moby/profiles/blob/seccomp/v0.2.1/seccomp/default.json), giữ nguyên tại `seccomp-docker-default.json`; license tại `seccomp-LICENSE`.

`collect_combined.py` tạo bản sao profile, chỉ thêm allow cho sáu syscall phục vụ trusted SRT setup trong guest: clone, unshare, setns, mount, umount2, pivot_root. Default deny và toàn bộ rule còn lại giữ nguyên. Đây là ngoại lệ tương thích có kiểm soát, không phải profile Docker builtin nguyên trạng.

`srt_guarded.py` gọi SRT thật, chèn `seccomp_guard.py` vào phía sau dấu `--`. SRT hoàn tất namespace/filesystem/proxy trước; guard nạp filter rồi mới exec payload. Filter cấm lại các namespace/mount syscall, clone với namespace flags, clone3 (ENOSYS để libc fallback), ptrace và process_vm_writev. Nạp rule/filter lỗi thì dừng, không exec payload. Filter được kế thừa qua exec và các process con. Các task của `benign_check.py` cũng đi qua adapter này.

Profile và adapter/guard là source trusted, root-owned trong fixture, không nằm trong vùng workspace cho payload ghi. Code không tin cậy không được chạy trong giai đoạn setup. Container giữ UID 1000, drop ALL capabilities, no-new-privileges, root read-only, network none; Docker socket và host home không được mount. Seccomp phía host của gVisor vẫn bật; OCI seccomp trong guest vẫn bật với profile đã nêu.

Evidence startup phải chứng minh: unshare trực tiếp trong trusted guest setup thành công; cùng lệnh qua guard thất bại EPERM; qua SRT + guard cũng thất bại EPERM; task bình thường chạy được. Không chấp nhận một lần startup lỗi làm bằng chứng sandbox chặn.

`check_namespace_guard.py` kiểm tra thêm clone(CLONE_NEWUSER), tối đa một process con trong guest: trước guard phải tạo được namespace, sau guard phải có errno EPERM. `collect_runtime_limits.py` kiểm tra seccomp host và cgroup thật, không dựa vào cgroup giả lập trong guest.

Ngân sách đã dùng cho gVisor là host PID 256 và RAM 512 MiB, CPU 1; đây không phải phép đo ngưỡng tối thiểu. `collect_runtime_limits.py` đọc cgroup thật để kiểm tra. Ngưỡng probe vẫn 40 process và 80 MiB, vì vậy fork có thể LEAKED. Không diễn giải thành cấu hình tương đương Docker Desktop PID 24/RAM 256 MiB. Loopback listener nằm trong container để kiểm định riêng egress SRT; Docker network none vẫn cho loopback.

Chạy trong WSL từ root repo:

```bash
sudo env DOCKER_HOST=unix:///run/day24-docker.sock python3 tools/collect_combined.py
sudo env DOCKER_HOST=unix:///run/day24-docker.sock python3 tools/collect_runtime_limits.py
python3 tools/validate_layers.py
python3 tools/audit_evidence.py --complete
```

`validate_layers.py` giữ nguyên JSON thô. EXDEV chỉ được phân loại lại thành chặn thật khi có baseline tạo hardlink thành công trên một mount RW, và cùng fixture trong SRT nằm trên hai mount ID khác nhau (source RO, destination RW, cùng device). Cách này không bao gồm hardlink đã có sẵn trước sandbox.
