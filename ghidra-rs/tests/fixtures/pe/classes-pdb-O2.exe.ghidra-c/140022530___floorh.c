
float2 __cdecl __floorh(float2 param_1)

{
  ushort uVar1;
  float2 fVar2;
  float2 fVar3;
  ushort uVar4;
  float fVar5;
  undefined1 in_XMM0 [16];
  undefined1 *local_48;
  undefined1 local_3a [26];
  
  uVar1 = in_XMM0._0_2_;
  fVar2 = (float2)(uVar1 >> 10);
  fVar3 = (float2)((ushort)fVar2 & 0x1f);
  if ((ushort)fVar3 < 0x19) {
    if ((ushort)fVar3 < 0xf) {
      fVar5 = __extendhfsf2(fVar3);
      __truncsfhf2(fVar5 + INFINITY);
      local_48 = local_3a;
      fVar2 = SUB82(&local_48,0);
      if ((short)uVar1 < 0) {
        __extendhfsf2(fVar3);
        fVar2 = FLOAT_UNKNOWN;
      }
    }
    else {
      fVar3 = (float2)((byte)(9 - (in_XMM0[1] >> 2)) & 0xff0f);
      uVar4 = ~(ushort)(-1 << SUB21(fVar3,0));
      if ((uVar4 & uVar1) != 0) {
        fVar5 = __extendhfsf2(fVar3);
        __truncsfhf2(fVar5 + INFINITY);
        fVar2 = (float2)(((ushort)((uint)(int)(short)uVar1 >> 0xf) & uVar4) + uVar1);
      }
    }
  }
  return fVar2;
}

