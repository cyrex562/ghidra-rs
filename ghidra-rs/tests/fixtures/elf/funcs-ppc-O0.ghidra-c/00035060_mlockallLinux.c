
c_int mlockallLinux(c_int flags)

{
  int *piVar1;
  byte in_cr0;
  
                    /* Unresolved local var: u32 r0_out@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    flags = -flags;
  }
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if (flags < 0) {
    piVar1 = __errno_location();
    *piVar1 = -flags;
    flags = -1;
  }
  return flags;
}

