
c_int linkLinux(c_char *old,c_char *new)

{
  int *piVar1;
  byte in_cr0;
  
                    /* Unresolved local var: u32 r0_out@[???]
                       Unresolved local var: u32 r4_out@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    old = (c_char *)-(int)old;
  }
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if ((int)old < 0) {
    piVar1 = __errno_location();
    *piVar1 = -(int)old;
    old = (c_char *)0xffffffff;
  }
  return (c_int)old;
}

