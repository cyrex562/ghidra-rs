
/* WARNING: Removing unreachable block (ram,0x00278e70) */
/* WARNING: Removing unreachable block (ram,0x00278f14) */
/* WARNING: Removing unreachable block (ram,0x00278ec4) */

longlong _Qp_qtoi(ulonglong *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  
  uVar2 = *param_1;
  uVar5 = (ushort)(uVar2 >> 0x30) & 0x7fff;
  uVar3 = 0;
  if (0x3ffe < uVar5) {
    if (0xffffffe0 < uVar5 - 0x401e) {
      uVar1 = param_1[1];
      __lshrti3(uVar2 & 0xffffffffffff | 0x1000000000000,uVar1,0x6f - (uVar2 >> 0x30) & 0x7f);
      iVar4 = -(int)uVar1;
      if (uVar2 < 0x8000000000000000) {
        iVar4 = (int)uVar1;
      }
      return (longlong)iVar4;
    }
    uVar3 = (uint)((longlong)uVar2 >> 0x3f) ^ 0x7fffffff;
  }
  return (longlong)(int)uVar3;
}

