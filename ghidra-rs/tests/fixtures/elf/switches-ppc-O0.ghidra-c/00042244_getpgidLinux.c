
i32 getpgidLinux(i32 pid)

{
  int *piVar1;
  byte in_cr0;
  
                    /* Unresolved local var: u32 r0_out@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    pid = -pid;
  }
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if (pid < 0) {
    piVar1 = __errno_location();
    *piVar1 = -pid;
    pid = -1;
  }
  return pid;
}

