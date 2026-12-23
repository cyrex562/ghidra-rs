
float __floattisf(ulong128 param_1)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  uint uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  uint uVar9;
  
  uVar7 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar6 = (ulonglong)param_1;
  if (uVar6 == 0 && uVar7 == 0) {
    return 0.0;
  }
  uVar8 = (longlong)uVar7 >> 0x3f;
  uVar5 = (uVar6 ^ uVar8) - uVar8;
  uVar8 = (uVar7 ^ uVar8) - (uVar8 + ((uVar6 ^ uVar8) < uVar8));
  uVar1 = (uint)LZCOUNT(uVar8);
  if (uVar8 == 0) {
    uVar1 = (int)LZCOUNT(uVar5) + 0x40;
  }
  if ((uVar1 ^ 0x7f) < 0x18) {
    uVar9 = (int)uVar5 << (ulonglong)(0x17 - (uVar1 ^ 0x7f) & 0x1f) ^ 0x800000;
  }
  else {
    uVar7 = (uVar7 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar7 & 0x5555555555555555) << 1;
    uVar7 = (uVar7 & 0xcccccccccccccccc) >> 2 | (uVar7 & 0x3333333333333333) << 2;
    uVar7 = (uVar7 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar7 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar7 = (uVar7 & 0xff00ff00ff00ff00) >> 8 | (uVar7 & 0xff00ff00ff00ff) << 8;
    uVar7 = (uVar7 & 0xffff0000ffff0000) >> 0x10 | (uVar7 & 0xffff0000ffff) << 0x10;
    uVar3 = (uVar6 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar6 & 0x5555555555555555) << 1;
    uVar3 = (uVar3 & 0xcccccccccccccccc) >> 2 | (uVar3 & 0x3333333333333333) << 2;
    uVar3 = (uVar3 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar3 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar3 = (uVar3 & 0xff00ff00ff00ff00) >> 8 | (uVar3 & 0xff00ff00ff00ff) << 8;
    uVar3 = (uVar3 & 0xffff0000ffff0000) >> 0x10 | (uVar3 & 0xffff0000ffff) << 0x10;
    uVar4 = 0x67 - uVar1;
    uVar9 = (uint)LZCOUNT(uVar3 >> 0x20 | uVar3 << 0x20);
    if (uVar6 == 0) {
      uVar9 = (int)LZCOUNT(uVar7 >> 0x20 | uVar7 << 0x20) + 0x40;
    }
    uVar2 = (uint)(uVar8 >> ((ulonglong)uVar4 & 0x3f));
    if ((uVar4 & 0x40) == 0) {
      uVar2 = (uint)(uVar8 * 2 << ((ulonglong)(uVar1 - 0x68) & 0x3f)) |
              (uint)(uVar5 >> ((ulonglong)uVar4 & 0x3f));
    }
    uVar9 = (uVar2 ^ 0x1000000) + 1 >> 1 & (uVar9 == (uVar4 & 0x7f) ^ 0xffffffff);
  }
  return (float)(uVar9 + (-uVar1 - 2 & 0xff) * 0x800000 |
                SUB164((undefined1  [16])param_1 >> 0x60,0) & 0x80000000);
}

