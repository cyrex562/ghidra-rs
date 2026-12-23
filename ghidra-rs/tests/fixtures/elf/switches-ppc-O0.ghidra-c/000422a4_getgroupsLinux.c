
c_int getgroupsLinux(c_int size,____u32 list)

{
  int *piVar1;
  byte in_cr0;
  
                    /* Unresolved local var: u32 r0_out@[???]
                       Unresolved local var: u32 r4_out@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    size = -size;
  }
                    /* Unresolved local var: isize signed@[???]
                       Unresolved local var: c_int casted@[???] */
  if (size < 0) {
    piVar1 = __errno_location();
    *piVar1 = -size;
    size = -1;
  }
  return size;
}

