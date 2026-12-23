
float2 __floatuntihf(ulong128 param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  uint uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ushort uVar10;
  
  uVar9 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar8 = (ulonglong)param_1;
  if (uVar8 == 0 && uVar9 == 0) {
    return FLOAT_UNKNOWN;
  }
  uVar1 = (uint)LZCOUNT(uVar9);
  if (uVar9 == 0) {
    uVar1 = (int)LZCOUNT(uVar8) + 0x40;
  }
  uVar4 = uVar1 ^ 0x7f;
  if (uVar4 < 0xb) {
    uVar10 = (ushort)((int)param_1 << (ulonglong)(10 - uVar4 & 0xf)) ^ 0x400;
  }
  else {
    uVar5 = (uVar9 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar9 & 0x5555555555555555) << 1;
    uVar5 = (uVar5 & 0xcccccccccccccccc) >> 2 | (uVar5 & 0x3333333333333333) << 2;
    uVar5 = (uVar5 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar5 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar5 = (uVar5 & 0xff00ff00ff00ff00) >> 8 | (uVar5 & 0xff00ff00ff00ff) << 8;
    uVar5 = (uVar5 & 0xffff0000ffff0000) >> 0x10 | (uVar5 & 0xffff0000ffff) << 0x10;
    uVar6 = (uVar8 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar8 & 0x5555555555555555) << 1;
    uVar6 = (uVar6 & 0xcccccccccccccccc) >> 2 | (uVar6 & 0x3333333333333333) << 2;
    uVar6 = (uVar6 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar6 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar6 = (uVar6 & 0xff00ff00ff00ff00) >> 8 | (uVar6 & 0xff00ff00ff00ff) << 8;
    uVar6 = (uVar6 & 0xffff0000ffff0000) >> 0x10 | (uVar6 & 0xffff0000ffff) << 0x10;
    uVar7 = 0x74 - uVar1;
    uVar2 = (uint)LZCOUNT(uVar6 >> 0x20 | uVar6 << 0x20);
    if (uVar8 == 0) {
      uVar2 = (int)LZCOUNT(uVar5 >> 0x20 | uVar5 << 0x20) + 0x40;
    }
    uVar3 = (uint)(uVar9 >> ((ulonglong)uVar7 & 0x3f));
    if ((uVar7 & 0x40) == 0) {
      uVar3 = (uint)((uVar9 << 1) << ((ulonglong)(uVar1 - 0x75) & 0x3f)) |
              (uint)(uVar8 >> ((ulonglong)uVar7 & 0x3f));
    }
    if (0xf < uVar4) {
      return FLOAT_UNKNOWN;
    }
    uVar10 = (ushort)((uVar3 ^ 0x800) + 1 >> 1) & 0x7fff & (uVar2 == (uVar7 & 0x7f) ^ 0xffff);
  }
  return (float2)(uVar10 + (-0x72 - (short)uVar1) * 0x400);
}

