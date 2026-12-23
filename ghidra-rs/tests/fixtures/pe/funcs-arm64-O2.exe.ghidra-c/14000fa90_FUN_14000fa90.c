
float2 FUN_14000fa90(float2 param_1)

{
  int iVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  float fVar8;
  
  fVar3 = (float)param_1;
  if ((int)fVar3 < 0x800000) {
    if ((float)param_1 != 0.0) {
      if ((int)fVar3 < 0) {
        return (float2)((fVar3 - fVar3) / 0.0);
      }
      iVar1 = -0x98;
      fVar3 = fVar3 * 33554432.0;
LAB_14000fb04:
      fVar2 = (float)(((int)fVar3 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
      fVar5 = fVar2 / (fVar2 + 2.0);
      fVar6 = fVar5 * fVar5;
      fVar8 = fVar6 * fVar6;
      fVar7 = fVar2 * fVar2 * 0.5;
      fVar4 = (float)((uint)(fVar2 - fVar7) & 0xfffff000);
      fVar2 = ((fVar2 - fVar4) - fVar7) +
              fVar5 * (fVar7 + fVar6 * (fVar8 * 0.28498787 + 0.6666666) +
                               fVar8 * (fVar8 * 0.24279079 + 0.40000972));
      fVar3 = (float)(int)(iVar1 + ((int)fVar3 + 0x4afb0dU >> 0x17));
      return (float2)(fVar3 * 0.3010292 +
                     fVar4 * 0.43432617 +
                     fVar2 * 0.43432617 + fVar3 * 7.903415e-07 + (fVar2 + fVar4) * -3.168997e-05);
    }
    fVar4 = -1.0 / (fVar3 * fVar3);
  }
  else {
    fVar4 = fVar3;
    if (((uint)fVar3 >> 0x17 < 0xff) && (fVar4 = 0.0, fVar3 != 1.0)) {
      iVar1 = -0x7f;
      goto LAB_14000fb04;
    }
  }
  return (float2)fVar4;
}

