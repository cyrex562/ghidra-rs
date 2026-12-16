
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

u32 geteuidLinux(void)

{
  u32 in__r3;
  byte in_cr0;
  
                    /* Unresolved local var: u32 r0_out@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    in__r3 = -in__r3;
  }
  return in__r3;
}

