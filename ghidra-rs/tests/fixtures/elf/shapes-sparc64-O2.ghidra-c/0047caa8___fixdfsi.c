
/* WARNING: Removing unreachable block (ram,0x0047caa8) */
/* WARNING: Removing unreachable block (ram,0x0047caec) */
/* WARNING: Removing unreachable block (ram,0x0047cb4c) */

longlong __fixdfsi(ulonglong param_1)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  
  uVar1 = (uint)(param_1 >> 0x20);
  uVar5 = uVar1 >> 0x14 & 0x7ff;
  uVar3 = 0;
  if (0x3fe < uVar5) {
    if (0xffffffe0 < uVar5 - 0x41e) {
      iVar2 = (int)((param_1 & 0xfffffffffffff | 0x10000000000000) >>
                   (0x33U - (char)(param_1 >> 0x34) & 0x3f));
      iVar4 = -iVar2;
      if (param_1 < 0x8000000000000000) {
        iVar4 = iVar2;
      }
      return (longlong)iVar4;
    }
    uVar3 = (int)uVar1 >> 0x1f ^ 0x7fffffff;
  }
  return (longlong)(int)uVar3;
}

