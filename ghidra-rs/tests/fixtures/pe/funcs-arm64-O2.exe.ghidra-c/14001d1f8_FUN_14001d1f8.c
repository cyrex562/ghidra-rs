
int FUN_14001d1f8(ulonglong param_1)

{
  ulonglong uVar1;
  uint uVar2;
  uint uVar3;
  
  if (param_1 == 0) {
    return 0;
  }
  uVar2 = (uint)LZCOUNT(param_1);
  uVar3 = uVar2 ^ 0x3f;
  if (uVar3 < 0xb) {
    uVar3 = (int)param_1 << (ulonglong)(10 - (uVar3 & 0xf) & 0x1f) ^ 0x400;
  }
  else {
    uVar1 = (param_1 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_1 & 0x5555555555555555) << 1;
    uVar1 = (uVar1 & 0xcccccccccccccccc) >> 2 | (uVar1 & 0x3333333333333333) << 2;
    uVar1 = (uVar1 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar1 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar1 = (uVar1 & 0xff00ff00ff00ff00) >> 8 | (uVar1 & 0xff00ff00ff00ff) << 8;
    uVar1 = (uVar1 & 0xffff0000ffff0000) >> 0x10 | (uVar1 & 0xffff0000ffff) << 0x10;
    if (0xf < uVar3) {
      return 0x7c00;
    }
    uVar3 = ((uint)(param_1 >> ((ulonglong)(0x34 - uVar2) & 0x3f)) ^ 0x800) + 1 >> 1 & 0x7fff &
            (LZCOUNT(uVar1 >> 0x20 | uVar1 << 0x20) == ((ulonglong)(0x34 - uVar2) & 0x3f) ^
            0xffffffff);
  }
  return uVar3 + (0x4e - uVar2) * 0x400;
}

