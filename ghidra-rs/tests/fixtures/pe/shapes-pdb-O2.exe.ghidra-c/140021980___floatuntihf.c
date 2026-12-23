
float2 __cdecl __floatuntihf(ulong128 *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  float2 fVar5;
  byte bVar6;
  
  uVar1 = (ulonglong)*param_1;
  uVar2 = *(ulonglong *)((longlong)param_1 + 8);
  if (uVar1 == 0 && uVar2 == 0) {
    return FLOAT_UNKNOWN;
  }
  lVar3 = 0x3f;
  if (uVar2 != 0) {
    for (; uVar2 >> lVar3 == 0; lVar3 = lVar3 + -1) {
    }
  }
  lVar4 = 0x3f;
  if (uVar1 != 0) {
    for (; uVar1 >> lVar4 == 0; lVar4 = lVar4 + -1) {
    }
  }
  fVar5 = (float2)(ushort)(byte)((byte)lVar4 ^ 0x3f | 0x40);
  if (uVar2 != 0) {
    fVar5 = (float2)((ushort)lVar3 ^ 0x3f);
  }
  bVar6 = SUB21(fVar5,0) ^ 0x7f;
  if (10 < bVar6) {
    for (; (uVar2 & 1) == 0; uVar2 = uVar2 >> 1 | 0x8000000000000000) {
    }
    lVar3 = 0;
    if (uVar1 != 0) {
      for (; (uVar1 >> lVar3 & 1) == 0; lVar3 = lVar3 + 1) {
      }
    }
    if (0xf < bVar6) {
      return fVar5;
    }
  }
  return (float2)((ushort)(byte)(0x8e - SUB21(fVar5,0)) << 10);
}

