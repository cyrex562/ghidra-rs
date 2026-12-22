
/* WARNING: Removing unreachable block (ram,0x0047c350) */
/* WARNING: Removing unreachable block (ram,0x0047c3b8) */
/* WARNING: Removing unreachable block (ram,0x0047c39c) */

longlong __fixxfsi(undefined8 param_1,uint param_2)

{
  uint uVar1;
  int iVar2;
  
  uVar1 = 0;
  if (0x3ffe < (param_2 & 0x7fff)) {
    uVar1 = (int)(param_2 << 0x10) >> 0x10;
    if ((param_2 & 0x7fff) < 0x401e) {
      __lshrti3(0,param_1,0x3eU - (longlong)(int)uVar1 & 0x7f);
      iVar2 = -(int)param_1;
      if (uVar1 < 0x80000000) {
        iVar2 = (int)param_1;
      }
      return (longlong)iVar2;
    }
    uVar1 = (int)(param_2 << 0x10) >> 0x1f ^ 0x7fffffff;
  }
  return (longlong)(int)uVar1;
}

