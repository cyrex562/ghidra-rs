
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

c_int munlockallLinux(void)

{
  int in__r3;
  int *piVar1;
  byte in_cr0;
  
                    /* Unresolved local var: u32 r0_out@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    in__r3 = -in__r3;
  }
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if (in__r3 < 0) {
    piVar1 = __errno_location();
    *piVar1 = -in__r3;
    in__r3 = -1;
  }
  return in__r3;
}

