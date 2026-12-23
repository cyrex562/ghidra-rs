
c_int symlinkatLinux(c_char *existing,c_int fd,c_char *new)

{
  int *piVar1;
  byte in_cr0;
  
                    /* Unresolved local var: u32 r0_out@[???]
                       Unresolved local var: u32 r4_out@[???]
                       Unresolved local var: u32 r5_out@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    existing = (c_char *)-(int)existing;
  }
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if ((int)existing < 0) {
    piVar1 = __errno_location();
    *piVar1 = -(int)existing;
    existing = (c_char *)0xffffffff;
  }
  return (c_int)existing;
}

