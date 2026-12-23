
int FUN_18001d4fc(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uint uVar5;
  uint uVar6;
  
  if (param_1 == 0 && param_2 == 0) {
    return 0;
  }
  uVar1 = (uint)LZCOUNT(param_2);
  if (param_2 == 0) {
    uVar1 = (int)LZCOUNT(param_1) + 0x40;
  }
  if ((uVar1 ^ 0x7f) < 0x18) {
    uVar6 = (int)param_1 << (ulonglong)(0x17 - (uVar1 ^ 0x7f) & 0x1f) ^ 0x800000;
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
    uVar6 = (uint)LZCOUNT(uVar4 >> 0x20 | uVar4 << 0x20);
    if (param_1 == 0) {
      uVar6 = (int)LZCOUNT(uVar3 >> 0x20 | uVar3 << 0x20) + 0x40;
    }
    uVar2 = (uint)(param_2 >> ((ulonglong)uVar5 & 0x3f));
    if ((uVar5 & 0x40) == 0) {
      uVar2 = (uint)((param_2 << 1) << ((ulonglong)(uVar1 - 0x68) & 0x3f)) |
              (uint)(param_1 >> ((ulonglong)uVar5 & 0x3f));
    }
    uVar6 = (uVar2 ^ 0x1000000) + 1 >> 1 & (uVar6 == (uVar5 & 0x7f) ^ 0xffffffff);
  }
  return uVar6 + (-uVar1 - 2 & 0xff) * 0x800000;
}

