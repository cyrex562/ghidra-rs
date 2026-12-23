
float2 __cdecl __ceilh(float2 param_1)

{
  float2 fVar1;
  float2 fVar2;
  ushort in_XMM0_Wa;
  float fVar3;
  undefined1 local_30 [16];
  
  fVar1 = (float2)(in_XMM0_Wa >> 10);
  fVar2 = (float2)((ushort)fVar1 & 0x1f);
  if ((ushort)fVar2 < 0x19) {
    if ((ushort)fVar2 < 0xf) {
      fVar3 = __extendhfsf2(fVar2);
      __truncsfhf2(fVar3 + INFINITY);
      fVar1 = SUB82(local_30,0);
      if ((-1 < (short)in_XMM0_Wa) && (fVar1 = FLOAT_UNKNOWN, in_XMM0_Wa == 0)) {
        fVar1 = FLOAT_UNKNOWN;
      }
    }
    else {
      fVar2 = (float2)((byte)(9 - (byte)(in_XMM0_Wa >> 10)) & 0xff0f);
      if ((~(ushort)(-1 << SUB21(fVar2,0)) & in_XMM0_Wa) != 0) {
        fVar3 = __extendhfsf2(fVar2);
        __truncsfhf2(fVar3 + INFINITY);
        fVar1 = FLOAT_UNKNOWN;
      }
    }
  }
  return fVar1;
}

