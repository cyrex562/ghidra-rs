
/* WARNING: Removing unreachable block (ram,0x00480968) */
/* WARNING: Removing unreachable block (ram,0x004809b8) */

ulonglong __ashrdi3(ulonglong param_1,int param_2)

{
  int iVar1;
  ulonglong uVar2;
  byte bVar3;
  int iVar4;
  
  iVar4 = (int)(param_1 >> 0x20);
  bVar3 = (byte)param_2;
  if (param_2 < 0x20) {
    if (param_2 == 0) {
      return param_1;
    }
    iVar1 = iVar4 >> (bVar3 & 0x1f);
    uVar2 = (param_1 >> 0x20) << (-bVar3 & 0x1f) | (param_1 & 0xffffffff) >> (bVar3 & 0x1f);
  }
  else {
    iVar1 = iVar4 >> 0x1f;
    uVar2 = (ulonglong)(iVar4 >> (bVar3 & 0x1f));
  }
  return (longlong)iVar1 << 0x20 | uVar2 & 0xffffffff;
}

