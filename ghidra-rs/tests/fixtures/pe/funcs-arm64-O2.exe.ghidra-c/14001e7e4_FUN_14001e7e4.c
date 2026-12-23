
uint FUN_14001e7e4(ulonglong param_1)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  uint uVar5;
  
  if (param_1 == 0) {
    return 0;
  }
  uVar2 = -param_1;
  if (-1 < (longlong)param_1) {
    uVar2 = param_1;
  }
  uVar1 = (uint)((longlong)param_1 >> 0x3f) & 0xffff8000;
  uVar4 = (uint)LZCOUNT(uVar2);
  uVar5 = uVar4 ^ 0x3f;
  if (uVar5 < 0xb) {
    uVar5 = (int)uVar2 << (ulonglong)(10 - (uVar5 & 0xf) & 0x1f) ^ 0x400;
  }
  else {
    uVar3 = (param_1 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_1 & 0x5555555555555555) << 1;
    uVar3 = (uVar3 & 0xcccccccccccccccc) >> 2 | (uVar3 & 0x3333333333333333) << 2;
    uVar3 = (uVar3 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar3 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar3 = (uVar3 & 0xff00ff00ff00ff00) >> 8 | (uVar3 & 0xff00ff00ff00ff) << 8;
    uVar3 = (uVar3 & 0xffff0000ffff0000) >> 0x10 | (uVar3 & 0xffff0000ffff) << 0x10;
    if (0xf < uVar5) {
      return uVar1 | 0x7c00;
    }
    uVar5 = ((uint)(uVar2 >> ((ulonglong)(0x34 - uVar4) & 0x3f)) ^ 0x800) + 1 >> 1 & 0x7fff &
            (LZCOUNT(uVar3 >> 0x20 | uVar3 << 0x20) == ((ulonglong)(0x34 - uVar4) & 0x3f) ^
            0xffffffff);
  }
  return uVar5 + (0x4e - uVar4) * 0x400 | uVar1;
}

