
/* WARNING: Removing unreachable block (ram,0x00279414) */
/* WARNING: Removing unreachable block (ram,0x00279494) */
/* WARNING: Removing unreachable block (ram,0x00279478) */
/* WARNING: Removing unreachable block (ram,0x00279434) */

ulonglong __fixxfdi(ulonglong param_1,uint param_2)

{
  uint uVar1;
  ulonglong uVar2;
  
  if ((param_2 & 0x7fff) < 0x3fff) {
    return 0;
  }
  uVar1 = (int)(param_2 << 0x10) >> 0x10;
  if (0x403d < (param_2 & 0x7fff)) {
    return (longlong)((int)(param_2 << 0x10) >> 0x1f) ^ 0x7fffffffffffffff;
  }
  __lshrti3(0,param_1,0x3eU - (longlong)(int)uVar1 & 0x7f);
  uVar2 = -param_1;
  if (uVar1 < 0x80000000) {
    uVar2 = param_1;
  }
  return uVar2;
}

