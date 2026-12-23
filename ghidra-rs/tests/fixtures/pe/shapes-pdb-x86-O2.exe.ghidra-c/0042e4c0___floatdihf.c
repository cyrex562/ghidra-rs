
float2 __cdecl __floatdihf(long64 param_1)

{
  int iVar1;
  int iVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  uint uVar9;
  ushort uVar10;
  uint uVar11;
  
  if (param_1 == 0) {
    return FLOAT_UNKNOWN;
  }
  uVar4 = (int)param_1._4_4_ >> 0x1f;
  uVar11 = ((uint)param_1 ^ uVar4) - uVar4;
  uVar4 = ((param_1._4_4_ ^ uVar4) - uVar4) - (uint)(((uint)param_1 ^ uVar4) < uVar4);
  iVar1 = 0x1f;
  if (uVar11 != 0) {
    for (; uVar11 >> iVar1 == 0; iVar1 = iVar1 + -1) {
    }
  }
  uVar3 = (ushort)((ulonglong)param_1 >> 0x30) & 0x8000;
  iVar2 = 0x1f;
  if (uVar4 != 0) {
    for (; uVar4 >> iVar2 == 0; iVar2 = iVar2 + -1) {
    }
  }
  bVar8 = (byte)iVar1 ^ 0x1f | 0x20;
  if (uVar4 != 0) {
    bVar8 = (byte)iVar2 ^ 0x1f;
  }
  bVar7 = bVar8 ^ 0x3f;
  if (bVar7 < 0xb) {
    uVar10 = (ushort)(uVar11 << (10 - bVar7 & 0x1f)) ^ 0x400;
  }
  else {
    uVar9 = 0;
    for (uVar5 = (uint)param_1; (uVar5 & 1) == 0; uVar5 = uVar5 >> 1 | 0x80000000) {
      uVar9 = uVar9 + 1;
    }
    iVar1 = 0;
    for (; (param_1._4_4_ & 1) == 0; param_1._4_4_ = param_1._4_4_ >> 1 | 0x80000000) {
      iVar1 = iVar1 + 1;
    }
    uVar5 = iVar1 + 0x20;
    if ((uint)param_1 != 0) {
      uVar5 = uVar9;
    }
    bVar6 = 0x34 - bVar8;
    uVar9 = uVar4 >> (bVar6 & 0x1f);
    if ((bVar6 & 0x20) == 0) {
      uVar9 = uVar11 >> (bVar6 & 0x1f) | uVar4 << 0x20 - (bVar6 & 0x1f);
    }
    if (0xf < bVar7) {
      return (float2)(uVar3 | 0x7c00);
    }
    uVar10 = ~(ushort)((bVar6 & 0x3f) == uVar5) & (ushort)(((uVar9 ^ 0x800) + 1 & 0xffff) >> 1);
  }
  return (float2)(uVar3 | uVar10 + (ushort)(byte)(0x4e - bVar8) * 0x400);
}

