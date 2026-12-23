
float2 __cdecl __powihf2(float2 param_1,int param_2)

{
  float2 fVar1;
  float2 fVar2;
  uint uVar3;
  undefined1 auVar4 [16];
  float fVar5;
  float fVar6;
  float2 local_40;
  
  fVar2 = FLOAT_UNKNOWN;
  if ((param_2 & 1U) != 0) {
    fVar2 = param_1;
  }
  uVar3 = param_2 + 1;
  if (2 < uVar3) {
    uVar3 = param_2;
    do {
      uVar3 = (int)uVar3 / 2;
      fVar6 = __extendhfsf2(param_1);
      fVar6 = fVar6 * fVar6;
      __truncsfhf2(fVar6);
      fVar5 = __extendhfsf2(fVar2);
      local_40 = SUB42(fVar6,0);
      fVar6 = __extendhfsf2(local_40);
      auVar4 = ZEXT416((uint)(fVar5 * fVar6));
      __truncsfhf2(fVar5 * fVar6);
      if ((uVar3 & 1) != 0) {
        fVar2 = auVar4._0_2_;
      }
      param_1 = local_40;
    } while (2 < uVar3 + 1);
  }
  fVar1 = (float2)uVar3;
  if (param_2 < 0) {
    fVar6 = __extendhfsf2(fVar2);
    fVar1 = __truncsfhf2(1.0 / fVar6);
  }
  return fVar1;
}

