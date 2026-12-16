
c_int pipeLinux(c_int (*fd) [2])

{
  int *piVar1;
  byte in_cr0;
  
                    /* Unresolved local var: u32 r0_out@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    fd = (c_int (*) [2])-(int)fd;
  }
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if ((int)fd < 0) {
    piVar1 = __errno_location();
    *piVar1 = -(int)fd;
    fd = (c_int (*) [2])0xffffffff;
  }
  return (c_int)fd;
}

