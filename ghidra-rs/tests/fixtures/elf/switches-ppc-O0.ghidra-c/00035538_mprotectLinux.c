
c_int mprotectLinux(anyopaque *addr,usize len,c_int prot)

{
  uint uVar1;
  int *piVar2;
  byte in_xer_so;
  
                    /* Unresolved local var: usize page_size@[???]
                       Unresolved local var: usize start@[???]
                       Unresolved local var: usize aligned_len@[???] */
                    /* Unresolved local var: usize size@[???] */
  if (cached_result.raw == 0) {
    uVar1 = sysconf(0x1e);
    cached_result.raw = 0x40000;
    if (0 < (int)uVar1) {
      cached_result.raw = uVar1 & ~((int)uVar1 >> 0x1f);
    }
  }
  uVar1 = -cached_result.raw & (uint)addr;
                    /* Unresolved local var: u32 r0_out@[???]
                       Unresolved local var: u32 r4_out@[???]
                       Unresolved local var: u32 r5_out@[???] */
  syscall(0);
  if ((bool)(in_xer_so & 1)) {
    uVar1 = -uVar1;
  }
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if ((int)uVar1 < 0) {
    piVar2 = __errno_location();
    *piVar2 = -uVar1;
    uVar1 = 0xffffffff;
  }
  return uVar1;
}

