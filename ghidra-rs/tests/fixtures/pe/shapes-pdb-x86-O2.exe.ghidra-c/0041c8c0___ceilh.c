
float2 __cdecl __ceilh(float2 param_1)

{
  float2 fVar1;
  float fVar2;
  
  fVar1 = (float2)((ushort)param_1 >> 10);
  if (((ushort)fVar1 & 0x1f) < 0x19) {
    if (((ushort)fVar1 & 0x1f) < 0xf) {
      fVar2 = __extendhfsf2(param_1);
      fVar1 = SUB42(fVar2 + INFINITY,0);
      __truncsfhf2(fVar2 + INFINITY);
      if ((-1 < (short)param_1) && (fVar1 = FLOAT_UNKNOWN, param_1 == FLOAT_UNKNOWN)) {
        fVar1 = FLOAT_UNKNOWN;
      }
    }
    else if ((~(ushort)(-1 << (9 - (byte)((ushort)param_1 >> 10) & 0xf)) & (ushort)param_1) != 0) {
      fVar2 = __extendhfsf2(param_1);
      fVar1 = SUB42(fVar2 + INFINITY,0);
      __truncsfhf2(fVar2 + INFINITY);
    }
  }
  return fVar1;
}

