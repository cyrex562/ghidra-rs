
c_int linkatLinux(c_int old_fd,c_char *old,c_int new_fd,c_char *new,c_int flags)

{
  int *piVar1;
  byte in_cr0;
  
                    /* Unresolved local var: u32 r0_out@[???]
                       Unresolved local var: u32 r4_out@[???]
                       Unresolved local var: u32 r5_out@[???]
                       Unresolved local var: u32 r6_out@[???]
                       Unresolved local var: u32 r7_out@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    old_fd = -old_fd;
  }
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if (old_fd < 0) {
    piVar1 = __errno_location();
    *piVar1 = -old_fd;
    old_fd = -1;
  }
  return old_fd;
}

