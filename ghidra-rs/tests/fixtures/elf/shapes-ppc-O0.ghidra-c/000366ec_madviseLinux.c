
c_int madviseLinux(anyopaque *addr,usize len,c_int advice)

{
  int *piVar1;
  byte in_cr0;
  
                    /* Unresolved local var: u32 r0_out@[???]
                       Unresolved local var: u32 r4_out@[???]
                       Unresolved local var: u32 r5_out@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    addr = (anyopaque *)-(int)addr;
  }
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if ((int)addr < 0) {
    piVar1 = __errno_location();
    *piVar1 = -(int)addr;
    addr = (anyopaque *)0xffffffff;
  }
  return (c_int)addr;
}

