
c_int posix_madviseLinux(anyopaque *addr,usize len,c_int advice)

{
  c_int cVar1;
  byte in_xer_so;
  
  cVar1 = 0;
  if (advice != 4) {
                    /* Unresolved local var: u32 r0_out@[???]
                       Unresolved local var: u32 r4_out@[???]
                       Unresolved local var: u32 r5_out@[???] */
    syscall(0);
    if ((bool)(in_xer_so & 1)) {
      addr = (anyopaque *)-(int)addr;
    }
    cVar1 = -(int)addr;
  }
  return cVar1;
}

