
uint FUN_18001ea78(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uint uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  uint uVar8;
  
  if (param_1 == 0 && param_2 == 0) {
    return 0;
  }
  uVar7 = (longlong)param_2 >> 0x3f;
  uVar6 = (param_1 ^ uVar7) - uVar7;
  uVar7 = (param_2 ^ uVar7) - (uVar7 + ((param_1 ^ uVar7) < uVar7));
  uVar1 = (uint)LZCOUNT(uVar7);
  if (uVar7 == 0) {
    uVar1 = (int)LZCOUNT(uVar6) + 0x40;
  }
  if ((uVar1 ^ 0x7f) < 0x18) {
    uVar8 = (int)uVar6 << (ulonglong)(0x17 - (uVar1 ^ 0x7f) & 0x1f) ^ 0x800000;
  }
  else {
    uVar3 = (param_2 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_2 & 0x5555555555555555) << 1;
    uVar3 = (uVar3 & 0xcccccccccccccccc) >> 2 | (uVar3 & 0x3333333333333333) << 2;
    uVar3 = (uVar3 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar3 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar3 = (uVar3 & 0xff00ff00ff00ff00) >> 8 | (uVar3 & 0xff00ff00ff00ff) << 8;
    uVar3 = (uVar3 & 0xffff0000ffff0000) >> 0x10 | (uVar3 & 0xffff0000ffff) << 0x10;
    uVar4 = (param_1 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_1 & 0x5555555555555555) << 1;
    uVar4 = (uVar4 & 0xcccccccccccccccc) >> 2 | (uVar4 & 0x3333333333333333) << 2;
    uVar4 = (uVar4 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar4 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar4 = (uVar4 & 0xff00ff00ff00ff00) >> 8 | (uVar4 & 0xff00ff00ff00ff) << 8;
    uVar4 = (uVar4 & 0xffff0000ffff0000) >> 0x10 | (uVar4 & 0xffff0000ffff) << 0x10;
    uVar5 = 0x67 - uVar1;
    uVar8 = (uint)LZCOUNT(uVar4 >> 0x20 | uVar4 << 0x20);
    if (param_1 == 0) {
      uVar8 = (int)LZCOUNT(uVar3 >> 0x20 | uVar3 << 0x20) + 0x40;
    }
    uVar2 = (uint)(uVar7 >> ((ulonglong)uVar5 & 0x3f));
    if ((uVar5 & 0x40) == 0) {
      uVar2 = (uint)(uVar7 * 2 << ((ulonglong)(uVar1 - 0x68) & 0x3f)) |
              (uint)(uVar6 >> ((ulonglong)uVar5 & 0x3f));
    }
    uVar8 = (uVar2 ^ 0x1000000) + 1 >> 1 & (uVar8 == (uVar5 & 0x7f) ^ 0xffffffff);
  }
  return uVar8 + (-uVar1 - 2 & 0xff) * 0x800000 | (uint)(param_2 >> 0x20) & 0x80000000;
}

