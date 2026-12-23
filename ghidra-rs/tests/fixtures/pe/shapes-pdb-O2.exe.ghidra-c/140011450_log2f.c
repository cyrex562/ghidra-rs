
float __cdecl log2f(float param_1)

{
  int iVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  
  if (0x7fffff < (int)param_1) {
    fVar2 = param_1;
    if ((uint)param_1 < 0x7f800000) {
      iVar1 = -0x7f;
      fVar2 = 0.0;
      if (param_1 != 1.0) goto LAB_1400114b3;
    }
    return fVar2;
  }
  if ((param_1 == 0.0) && (!NAN(param_1))) {
    return -1.0 / (param_1 * param_1);
  }
  if ((int)param_1 < 0) {
    return (param_1 - param_1) / 0.0;
  }
  param_1 = param_1 * 33554432.0;
  iVar1 = -0x98;
LAB_1400114b3:
  fVar2 = (float)(((int)param_1 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
  fVar3 = fVar2 / (fVar2 + 2.0);
  fVar4 = fVar3 * fVar3;
  fVar5 = fVar4 * fVar4;
  fVar6 = fVar2 * 0.5 * fVar2;
  fVar7 = (float)((uint)(fVar2 - fVar6) & 0xfffff000);
  fVar2 = (fVar6 + fVar5 * (fVar5 * 0.24279079 + 0.40000972) +
                   fVar4 * (fVar5 * 0.28498787 + 0.6666666)) * fVar3 + ((fVar2 - fVar7) - fVar6);
  return (float)(int)(((int)param_1 + 0x4afb0dU >> 0x17) + iVar1) +
         fVar7 * 1.4428711 + fVar2 * 1.4428711 + (fVar2 + fVar7) * -0.00017605285;
}

