
c_int capsetLinux(anyopaque *hdrp,anyopaque *datap)

{
  int *piVar1;
  byte in_cr0;
  
                    /* Unresolved local var: u32 r0_out@[???]
                       Unresolved local var: u32 r4_out@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    hdrp = (anyopaque *)-(int)hdrp;
  }
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if ((int)hdrp < 0) {
    piVar1 = __errno_location();
    *piVar1 = -(int)hdrp;
    hdrp = (anyopaque *)0xffffffff;
  }
  return (c_int)hdrp;
}

