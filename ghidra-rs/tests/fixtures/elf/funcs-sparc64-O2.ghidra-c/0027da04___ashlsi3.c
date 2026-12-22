
/* WARNING: Removing unreachable block (ram,0x0027da04) */
/* WARNING: Removing unreachable block (ram,0x0027da68) */

longlong __ashlsi3(ulonglong param_1,int param_2)

{
  ulonglong uVar1;
  byte bVar2;
  ulonglong uVar3;
  
  bVar2 = (byte)param_2;
  if (param_2 < 0x10) {
    if (param_2 == 0) goto LAB_0027da64;
    uVar1 = (param_1 & 0xffff) >> (-bVar2 & 0xf) |
            ((param_1 & 0xffffffff) >> 0x10) << (bVar2 & 0x1f);
    uVar3 = param_1 << (bVar2 & 0x1f) & 0xffff;
  }
  else {
    uVar3 = 0;
    uVar1 = param_1 << (bVar2 & 0xf);
  }
  param_1 = uVar1 << 0x10 | uVar3;
LAB_0027da64:
  return (longlong)(int)param_1;
}

