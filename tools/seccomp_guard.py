"""Fail-closed payload filter restoring namespace/mount denials after SRT setup.

Used ONLY in gVisor: the OCI startup profile permits its trusted SRT supervisor
to make virtual namespaces, then this filter is loaded before each payload exec.
It does not change gVisor's host-side seccomp filter.
"""
import ctypes as c
import ctypes.util
import errno
import os
import sys

lib = c.CDLL(ctypes.util.find_library('seccomp') or 'libseccomp.so.2', use_errno=True)
lib.seccomp_init.argtypes=[c.c_uint32]
lib.seccomp_init.restype=c.c_void_p
lib.seccomp_syscall_resolve_name.argtypes=[c.c_char_p]
lib.seccomp_syscall_resolve_name.restype=c.c_int
lib.seccomp_load.argtypes=[c.c_void_p]
lib.seccomp_release.argtypes=[c.c_void_p]


class Arg(c.Structure):
    _fields_=[('arg',c.c_uint),('op',c.c_uint),('datum_a',c.c_uint64),('datum_b',c.c_uint64)]


lib.seccomp_rule_add_array.argtypes=[c.c_void_p,c.c_uint32,c.c_int,c.c_uint,c.POINTER(Arg)]
ALLOW=0x7fff0000
ERRNO=0x00050000
ctx=lib.seccomp_init(ALLOW)
if not ctx:
    raise SystemExit('seccomp guard: init failed')
try:
    def deny(name,number=errno.EPERM,arg=None):
        syscall=lib.seccomp_syscall_resolve_name(name.encode())
        if syscall < 0:
            return
        rc=lib.seccomp_rule_add_array(ctx,ERRNO|number,syscall,1 if arg is not None else 0,c.pointer(arg) if arg is not None else None)
        if rc:
            raise RuntimeError(f'seccomp rule {name}: {rc}')
    for name in ['unshare','setns','mount','umount2','pivot_root','open_tree','move_mount',
                 'fsopen','fsconfig','fsmount','fspick','mount_setattr','ptrace','process_vm_writev']:
        deny(name)
    deny('clone3',errno.ENOSYS)
    for bit in [0x10000000,0x00020000,0x02000000,0x08000000,0x40000000,0x20000000,0x04000000]:
        deny('clone',arg=Arg(0,7,bit,bit))
    libc=c.CDLL(None,use_errno=True)
    if libc.prctl(38,1,0,0,0) != 0 or lib.seccomp_load(ctx) != 0:
        raise RuntimeError('seccomp guard: kernel rejected filter')
finally:
    lib.seccomp_release(ctx)
print('seccomp_guard: namespace/mount deny loaded before payload',file=sys.stderr)
os.execvp(sys.argv[1],sys.argv[1:])
