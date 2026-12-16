
isize teeLinux(c_int src,c_int dest,usize len,c_uint flags)

{
  int *piVar1;
  byte in_cr0;
  
                    /* Unresolved local var: u32 r0_out@[???]
                       Unresolved local var: u32 r4_out@[???]
                       Unresolved local var: u32 r5_out@[???]
                       Unresolved local var: u32 r6_out@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    src = -src;
  }
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if (src < 0) {
    piVar1 = __errno_location();
    *piVar1 = -src;
    src = -1;
  }
  return src;
}

