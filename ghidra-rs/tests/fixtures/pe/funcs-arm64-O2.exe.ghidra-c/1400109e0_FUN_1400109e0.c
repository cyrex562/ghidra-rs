
float2 FUN_1400109e0(float2 param_1)

{
  int iVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  
  fVar3 = (float)param_1;
  if ((int)fVar3 < 0x800000) {
    if ((float)param_1 != 0.0) {
      if ((int)fVar3 < 0) {
        return (float2)((fVar3 - fVar3) / 0.0);
      }
      iVar1 = -0x98;
      fVar3 = fVar3 * 33554432.0;
LAB_140010a54:
      fVar2 = (float)(((int)fVar3 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
      fVar4 = fVar2 / (fVar2 + 2.0);
      fVar5 = fVar4 * fVar4;
      fVar6 = fVar5 * fVar5;
      fVar7 = (float)(int)(iVar1 + ((int)fVar3 + 0x4afb0dU >> 0x17));
      fVar3 = fVar2 * fVar2 * 0.5;
      return (float2)(fVar7 * 0.6931381 +
                     fVar2 + ((fVar7 * 9.058001e-06 +
                              fVar4 * (fVar3 + fVar5 * (fVar6 * 0.28498787 + 0.6666666) +
                                               fVar6 * (fVar6 * 0.24279079 + 0.40000972))) - fVar3))
      ;
    }
    fVar2 = -1.0 / (fVar3 * fVar3);
  }
  else {
    fVar2 = fVar3;
    if (((uint)fVar3 >> 0x17 < 0xff) && (fVar2 = 0.0, fVar3 != 1.0)) {
      iVar1 = -0x7f;
      goto LAB_140010a54;
    }
  }
  return (float2)fVar2;
}

