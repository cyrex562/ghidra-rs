
/* WARNING: Removing unreachable block (ram,0x00480910) */
/* WARNING: Removing unreachable block (ram,0x00480960) */

ulonglong __lshrdi3(ulonglong param_1,int param_2)

{
  ulonglong uVar1;
  byte bVar3;
  ulonglong uVar2;
  ulonglong uVar4;
  
  uVar4 = param_1 >> 0x20;
  bVar3 = (byte)param_2;
  if (param_2 < 0x20) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar2 = uVar4 << (-bVar3 & 0x1f) | (param_1 & 0xffffffff) >> (bVar3 & 0x1f);
    uVar1 = (uVar4 >> (bVar3 & 0x1f)) << 0x20;
  }
  else {
    uVar1 = 0;
    uVar2 = uVar4 >> (bVar3 & 0x1f);
  }
  return uVar1 | uVar2 & 0xffffffff;
}

