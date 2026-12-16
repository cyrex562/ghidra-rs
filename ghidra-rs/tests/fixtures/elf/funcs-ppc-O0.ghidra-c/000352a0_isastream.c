
c_int isastream(c_int fd)

{
  int *piVar1;
  byte in_cr0;
  
                    /* Unresolved local var: u32 r0_out@[???]
                       Unresolved local var: u32 r4_out@[???]
                       Unresolved local var: u32 r5_out@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    fd = -fd;
  }
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if (fd < 0) {
    piVar1 = __errno_location();
    *piVar1 = -fd;
    fd = -1;
  }
  return fd >> 0x1f;
}

