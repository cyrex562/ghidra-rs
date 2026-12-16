
long __syscall_ret(unsigned_long r)

{
  int *piVar1;
  int iVar2;
  
  if (0xfffff000 < r) {
    iVar2 = -r;
    piVar1 = __errno_location();
    r = 0xffffffff;
    *piVar1 = iVar2;
  }
  return r;
}

