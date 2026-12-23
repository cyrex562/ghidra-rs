
float2 __cdecl __floorh(float2 param_1)

{
  float2 fVar1;
  ushort uVar2;
  float fVar3;
  
  fVar1 = (float2)((ushort)param_1 >> 10);
  if (((ushort)fVar1 & 0x1f) < 0x19) {
    if (((ushort)fVar1 & 0x1f) < 0xf) {
      fVar3 = __extendhfsf2(param_1);
      fVar3 = fVar3 + INFINITY;
      __truncsfhf2(fVar3);
      if (-1 < (short)param_1) {
        return SUB42(fVar3,0);
      }
      __extendhfsf2(param_1);
      fVar1 = FLOAT_UNKNOWN;
    }
    else {
      uVar2 = ~(ushort)(-1 << (9 - (byte)((ushort)param_1 >> 10) & 0xf));
      if ((uVar2 & (ushort)param_1) == 0) {
        return fVar1;
      }
      fVar3 = __extendhfsf2(param_1);
      __truncsfhf2(fVar3 + INFINITY);
      fVar1 = (float2)(((ushort)((uint)(int)(short)param_1 >> 0xf) & uVar2) + (short)param_1);
    }
  }
  return fVar1;
}

