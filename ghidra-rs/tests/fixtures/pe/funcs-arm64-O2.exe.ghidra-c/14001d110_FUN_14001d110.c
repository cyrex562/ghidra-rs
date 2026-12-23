
int FUN_14001d110(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  uint uVar6;
  uint uVar7;
  
  if (param_1 == 0 && param_2 == 0) {
    return 0;
  }
  uVar1 = (uint)LZCOUNT(param_2);
  if (param_2 == 0) {
    uVar1 = (int)LZCOUNT(param_1) + 0x40;
  }
  uVar7 = uVar1 ^ 0x7f;
  if (uVar7 < 0xb) {
    uVar7 = (int)param_1 << (ulonglong)(10 - uVar7 & 0xf) ^ 0x400;
  }
  else {
    uVar4 = (param_2 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_2 & 0x5555555555555555) << 1;
    uVar4 = (uVar4 & 0xcccccccccccccccc) >> 2 | (uVar4 & 0x3333333333333333) << 2;
    uVar4 = (uVar4 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar4 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar4 = (uVar4 & 0xff00ff00ff00ff00) >> 8 | (uVar4 & 0xff00ff00ff00ff) << 8;
    uVar4 = (uVar4 & 0xffff0000ffff0000) >> 0x10 | (uVar4 & 0xffff0000ffff) << 0x10;
    uVar5 = (param_1 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_1 & 0x5555555555555555) << 1;
    uVar5 = (uVar5 & 0xcccccccccccccccc) >> 2 | (uVar5 & 0x3333333333333333) << 2;
    uVar5 = (uVar5 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar5 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar5 = (uVar5 & 0xff00ff00ff00ff00) >> 8 | (uVar5 & 0xff00ff00ff00ff) << 8;
    uVar5 = (uVar5 & 0xffff0000ffff0000) >> 0x10 | (uVar5 & 0xffff0000ffff) << 0x10;
    uVar6 = 0x74 - uVar1;
    uVar2 = (uint)LZCOUNT(uVar5 >> 0x20 | uVar5 << 0x20);
    if (param_1 == 0) {
      uVar2 = (int)LZCOUNT(uVar4 >> 0x20 | uVar4 << 0x20) + 0x40;
    }
    uVar3 = (uint)(param_2 >> ((ulonglong)uVar6 & 0x3f));
    if ((uVar6 & 0x40) == 0) {
      uVar3 = (uint)((param_2 << 1) << ((ulonglong)(uVar1 - 0x75) & 0x3f)) |
              (uint)(param_1 >> ((ulonglong)uVar6 & 0x3f));
    }
    if (0xf < uVar7) {
      return 0x7c00;
    }
    uVar7 = (uVar3 ^ 0x800) + 1 >> 1 & 0x7fff & (uVar2 == (uVar6 & 0x7f) ^ 0xffffffff);
  }
  return uVar7 + (-0x72 - uVar1) * 0x400;
}

