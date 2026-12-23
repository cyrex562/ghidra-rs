
float2 __floattihf(ulong128 param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  ulonglong uVar5;
  uint uVar6;
  ulonglong uVar7;
  ushort uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ushort uVar12;
  
  uVar10 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar9 = (ulonglong)param_1;
  if (uVar9 == 0 && uVar10 == 0) {
    return FLOAT_UNKNOWN;
  }
  uVar11 = (longlong)uVar10 >> 0x3f;
  uVar7 = (uVar9 ^ uVar11) - uVar11;
  uVar11 = (uVar10 ^ uVar11) - (uVar11 + ((uVar9 ^ uVar11) < uVar11));
  uVar8 = SUB162((undefined1  [16])param_1 >> 0x7f,0) & 0x8000;
  uVar1 = (uint)LZCOUNT(uVar11);
  if (uVar11 == 0) {
    uVar1 = (int)LZCOUNT(uVar7) + 0x40;
  }
  uVar4 = uVar1 ^ 0x7f;
  if (uVar4 < 0xb) {
    uVar12 = (ushort)((int)uVar7 << (ulonglong)(10 - uVar4 & 0xf)) ^ 0x400;
  }
  else {
    uVar10 = (uVar10 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar10 & 0x5555555555555555) << 1;
    uVar10 = (uVar10 & 0xcccccccccccccccc) >> 2 | (uVar10 & 0x3333333333333333) << 2;
    uVar10 = (uVar10 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar10 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar10 = (uVar10 & 0xff00ff00ff00ff00) >> 8 | (uVar10 & 0xff00ff00ff00ff) << 8;
    uVar10 = (uVar10 & 0xffff0000ffff0000) >> 0x10 | (uVar10 & 0xffff0000ffff) << 0x10;
    uVar5 = (uVar9 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar9 & 0x5555555555555555) << 1;
    uVar5 = (uVar5 & 0xcccccccccccccccc) >> 2 | (uVar5 & 0x3333333333333333) << 2;
    uVar5 = (uVar5 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar5 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar5 = (uVar5 & 0xff00ff00ff00ff00) >> 8 | (uVar5 & 0xff00ff00ff00ff) << 8;
    uVar5 = (uVar5 & 0xffff0000ffff0000) >> 0x10 | (uVar5 & 0xffff0000ffff) << 0x10;
    uVar6 = 0x74 - uVar1;
    uVar2 = (uint)LZCOUNT(uVar5 >> 0x20 | uVar5 << 0x20);
    if (uVar9 == 0) {
      uVar2 = (int)LZCOUNT(uVar10 >> 0x20 | uVar10 << 0x20) + 0x40;
    }
    uVar3 = (uint)(uVar11 >> ((ulonglong)uVar6 & 0x3f));
    if ((uVar6 & 0x40) == 0) {
      uVar3 = (uint)(uVar11 * 2 << ((ulonglong)(uVar1 - 0x75) & 0x3f)) |
              (uint)(uVar7 >> ((ulonglong)uVar6 & 0x3f));
    }
    if (0xf < uVar4) {
      return (float2)(uVar8 | 0x7c00);
    }
    uVar12 = (ushort)((uVar3 ^ 0x800) + 1 >> 1) & 0x7fff & (uVar2 == (uVar6 & 0x7f) ^ 0xffff);
  }
  return (float2)(uVar12 + (-0x72 - (short)uVar1) * 0x400 | uVar8);
}

