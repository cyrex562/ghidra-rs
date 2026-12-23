
float2 __cdecl __floatundihf(ulong64 param_1)

{
  int iVar1;
  int iVar2;
  float2 fVar3;
  byte bVar4;
  
  if (param_1 == 0) {
    fVar3 = FLOAT_UNKNOWN;
  }
  else {
    iVar1 = 0x1f;
    if ((uint)param_1 != 0) {
      for (; (uint)param_1 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    iVar2 = 0x1f;
    if (param_1._4_4_ != 0) {
      for (; param_1._4_4_ >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    fVar3 = (float2)((ushort)iVar1 ^ 0x1f | 0x20);
    if (param_1._4_4_ != 0) {
      fVar3 = (float2)((ushort)iVar2 ^ 0x1f);
    }
    bVar4 = SUB21(fVar3,0) ^ 0x3f;
    if (10 < bVar4) {
      for (; (param_1._4_4_ & 1) == 0; param_1._4_4_ = param_1._4_4_ >> 1 | 0x80000000) {
      }
      for (; ((uint)param_1 & 1) == 0; param_1._0_4_ = (uint)param_1 >> 1 | 0x80000000) {
      }
      if (0xf < bVar4) {
        return fVar3;
      }
    }
    fVar3 = (float2)((ushort)(byte)(0x4e - SUB21(fVar3,0)) << 10);
  }
  return fVar3;
}

