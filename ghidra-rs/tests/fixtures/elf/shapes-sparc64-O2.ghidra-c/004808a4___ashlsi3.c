
/* WARNING: Removing unreachable block (ram,0x004808a4) */
/* WARNING: Removing unreachable block (ram,0x00480908) */

longlong __ashlsi3(ulonglong param_1,int param_2)

{
  ulonglong uVar1;
  byte bVar2;
  ulonglong uVar3;
  
  bVar2 = (byte)param_2;
  if (param_2 < 0x10) {
    if (param_2 == 0) goto LAB_00480904;
    uVar1 = (param_1 & 0xffff) >> (-bVar2 & 0xf) |
            ((param_1 & 0xffffffff) >> 0x10) << (bVar2 & 0x1f);
    uVar3 = param_1 << (bVar2 & 0x1f) & 0xffff;
  }
  else {
    uVar3 = 0;
    uVar1 = param_1 << (bVar2 & 0xf);
  }
  param_1 = uVar1 << 0x10 | uVar3;
LAB_00480904:
  return (longlong)(int)param_1;
}

