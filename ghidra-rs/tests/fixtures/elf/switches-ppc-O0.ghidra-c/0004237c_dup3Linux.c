
c_int dup3Linux(c_int old,c_int new,c_int flags)

{
  c_int cVar1;
  int *piVar2;
  byte in_xer_so;
  byte in_cr0;
  
  do {
                    /* Unresolved local var: u32 r0_out@[???]
                       Unresolved local var: u32 r4_out@[???]
                       Unresolved local var: u32 r5_out@[???] */
    syscall(0);
    cVar1 = old;
    if ((bool)(in_cr0 & 1)) {
      cVar1 = -old;
    }
    in_cr0 = in_xer_so & 1;
  } while (cVar1 == -0x10);
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if (cVar1 < 0) {
    piVar2 = __errno_location();
    *piVar2 = -cVar1;
    cVar1 = -1;
  }
  return cVar1;
}

