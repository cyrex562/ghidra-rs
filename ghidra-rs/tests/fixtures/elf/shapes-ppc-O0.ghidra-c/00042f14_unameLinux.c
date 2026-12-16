
c_int unameLinux(os_linux_utsname *uts)

{
  int *piVar1;
  byte in_cr0;
  
                    /* Unresolved local var: u32 r0_out@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    uts = (os_linux_utsname *)-(int)uts;
  }
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if ((int)uts < 0) {
    piVar1 = __errno_location();
    *piVar1 = -(int)uts;
    uts = (os_linux_utsname *)0xffffffff;
  }
  return (c_int)uts;
}

