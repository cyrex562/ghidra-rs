
c_int posix_close(i32 fd)

{
  c_int cVar1;
  int *piVar2;
  byte in_cr0;
  
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: u32 r0_out@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    fd = -fd;
  }
  cVar1 = 0;
  if ((fd < 0) && (fd != -4)) {
    piVar2 = __errno_location();
    cVar1 = -1;
    *piVar2 = -fd;
  }
  return cVar1;
}

