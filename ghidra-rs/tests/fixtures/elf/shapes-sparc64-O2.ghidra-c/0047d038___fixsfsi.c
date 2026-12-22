
/* WARNING: Removing unreachable block (ram,0x0047d038) */
/* WARNING: Removing unreachable block (ram,0x0047d07c) */
/* WARNING: Removing unreachable block (ram,0x0047d0cc) */

longlong __fixsfsi(uint param_1)

{
  char cVar1;
  int iVar2;
  uint uVar4;
  ulonglong uVar3;
  uint uVar5;
  int iVar6;
  
  uVar4 = param_1 >> 0x17 & 0xff;
  uVar5 = 0;
  if (0x7e < uVar4) {
    if (0xffffffe0 < uVar4 - 0x9e) {
      uVar3 = (ulonglong)param_1 & 0xffffffff007fffff | 0x800000;
      cVar1 = (char)(param_1 >> 0x17);
      if (uVar4 < 0x96) {
        iVar2 = (int)(uVar3 >> (0x16U - cVar1 & 0x1f));
      }
      else {
        iVar2 = (int)(uVar3 << (cVar1 + 10U & 0x1f));
      }
      iVar6 = -iVar2;
      if (param_1 < 0x80000000) {
        iVar6 = iVar2;
      }
      return (longlong)iVar6;
    }
    uVar5 = (int)param_1 >> 0x1f ^ 0x7fffffff;
  }
  return (longlong)(int)uVar5;
}

