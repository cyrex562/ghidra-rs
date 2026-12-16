
c_int execveLinux(c_char *path,____0_c_char *argv,____0_c_char *envp)

{
  int *piVar1;
  byte in_cr0;
  
                    /* Unresolved local var: u32 r0_out@[???]
                       Unresolved local var: u32 r4_out@[???]
                       Unresolved local var: u32 r5_out@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    path = (c_char *)-(int)path;
  }
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if ((int)path < 0) {
    piVar1 = __errno_location();
    *piVar1 = -(int)path;
    path = (c_char *)0xffffffff;
  }
  return (c_int)path;
}

