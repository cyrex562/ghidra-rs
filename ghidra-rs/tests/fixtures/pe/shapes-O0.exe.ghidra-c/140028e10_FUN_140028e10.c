
ulonglong FUN_140028e10(ulonglong param_1,int param_2)

{
  uint uVar1;
  uint uVar2;
  byte bVar3;
  
  bVar3 = (byte)param_2;
  uVar2 = (uint)param_1;
  if (param_2 < 0x10) {
    if (param_2 == 0) {
      return param_1 & 0xffffffff;
    }
    uVar1 = (uVar2 & 0xffff) >> (-bVar3 & 0xf) |
            ((uint)(param_1 >> 0x10) & 0xffff) << (bVar3 & 0x1f);
    uVar2 = uVar2 << (bVar3 & 0x1f) & 0xffff;
  }
  else {
    uVar1 = uVar2 << (bVar3 & 0xf);
    uVar2 = 0;
  }
  return (ulonglong)(uVar1 << 0x10 | uVar2);
}

