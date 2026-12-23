
float logf(float param_1)

{
  int iVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  
  if ((int)param_1 < 0x800000) {
    if (param_1 != 0.0) {
      if ((int)param_1 < 0) {
        return (param_1 - param_1) / 0.0;
      }
      iVar1 = -0x98;
      param_1 = param_1 * 33554432.0;
LAB_1400120f8:
      fVar2 = (float)(((int)param_1 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
      fVar3 = fVar2 / (fVar2 + 2.0);
      fVar4 = fVar3 * fVar3;
      fVar6 = fVar4 * fVar4;
      fVar7 = (float)(int)(iVar1 + ((int)param_1 + 0x4afb0dU >> 0x17));
      fVar5 = fVar2 * fVar2 * 0.5;
      return fVar7 * 0.6931381 +
             fVar2 + ((fVar7 * 9.058001e-06 +
                      fVar3 * (fVar5 + fVar4 * (fVar6 * 0.28498787 + 0.6666666) +
                                       fVar6 * (fVar6 * 0.24279079 + 0.40000972))) - fVar5);
    }
    fVar2 = -1.0 / (param_1 * param_1);
  }
  else {
    fVar2 = param_1;
    if (((uint)param_1 >> 0x17 < 0xff) && (fVar2 = 0.0, param_1 != 1.0)) {
      iVar1 = -0x7f;
      goto LAB_1400120f8;
    }
  }
  return fVar2;
}

