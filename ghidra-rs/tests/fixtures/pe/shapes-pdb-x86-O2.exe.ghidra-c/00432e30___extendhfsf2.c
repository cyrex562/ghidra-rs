
float __cdecl __extendhfsf2(float2 param_1)

{
  ushort uVar1;
  float2 fVar2;
  uint uVar3;
  uint uVar4;
  
  fVar2 = ABS(param_1);
  if ((ushort)((short)fVar2 - 0x400U) < 0x7800) {
    uVar3 = (uint)(ushort)fVar2 * 0x2000 + 0x38000000;
  }
  else {
    uVar3 = (uint)(ushort)fVar2;
    if (uVar3 < 0x7c00) {
      if (ABS(param_1) == FLOAT_UNKNOWN) {
        uVar3 = 0;
      }
      else {
        uVar1 = 0xf;
        if (ABS(param_1) != FLOAT_UNKNOWN) {
          for (; (ushort)fVar2 >> uVar1 == 0; uVar1 = uVar1 - 1) {
          }
        }
        uVar4 = (uVar1 ^ 0xf) + 0x1b & 0x1f;
        uVar3 = uVar3 << ((char)uVar4 + 0xdU & 0x1f) ^ 0x800000 | uVar4 * -0x800000 + 0x38800000;
      }
    }
    else {
      uVar3 = uVar3 << 0xd | 0x7f800000;
    }
  }
  return (float)(((ushort)param_1 & 0x8000) << 0x10 | uVar3);
}

