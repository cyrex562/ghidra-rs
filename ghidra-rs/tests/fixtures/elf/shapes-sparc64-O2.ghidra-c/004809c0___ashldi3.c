
/* WARNING: Removing unreachable block (ram,0x004809c0) */
/* WARNING: Removing unreachable block (ram,0x00480a14) */

ulonglong __ashldi3(ulonglong param_1,int param_2)

{
  ulonglong uVar1;
  byte bVar2;
  ulonglong uVar3;
  
  bVar2 = (byte)param_2;
  if (param_2 < 0x20) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar1 = (param_1 >> 0x20) << (bVar2 & 0x1f) | (param_1 & 0xffffffff) >> (-bVar2 & 0x1f);
    uVar3 = param_1 << (bVar2 & 0x1f) & 0xffffffff;
  }
  else {
    uVar3 = 0;
    uVar1 = param_1 << (bVar2 & 0x1f);
  }
  return uVar1 << 0x20 | uVar3;
}

