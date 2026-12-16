
/* DWARF original prototype: c_int rebootLinux(c_int cmd) */

c_int rebootLinux(c_int cmd)

{
  int iVar1;
  int *piVar2;
  byte in_cr0;
  
                    /* Unresolved local var: u32 r0_out@[???]
                       Unresolved local var: u32 r4_out@[???]
                       Unresolved local var: u32 r5_out@[???]
                       Unresolved local var: u32 r6_out@[???] */
  iVar1 = -0x11e2153;
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    iVar1 = 0x11e2153;
  }
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if (iVar1 < 0) {
    piVar2 = __errno_location();
    *piVar2 = -iVar1;
    iVar1 = -1;
  }
  return iVar1;
}

