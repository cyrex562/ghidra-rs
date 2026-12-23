
float __cdecl log10f(float param_1)

{
  int iVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  float fVar8;
  
  if (0x7fffff < (int)param_1) {
    fVar2 = param_1;
    if ((uint)param_1 < 0x7f800000) {
      iVar1 = -0x7f;
      fVar2 = 0.0;
      if (param_1 != 1.0) goto LAB_14001efe3;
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
LAB_14001efe3:
  fVar4 = (float)(((int)param_1 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
  fVar2 = fVar4 / (fVar4 + 2.0);
  fVar5 = fVar2 * fVar2;
  fVar7 = fVar5 * fVar5;
  fVar6 = fVar4 * 0.5 * fVar4;
  fVar8 = (float)((uint)(fVar4 - fVar6) & 0xfffff000);
  fVar3 = (float)(int)(((int)param_1 + 0x4afb0dU >> 0x17) + iVar1);
  fVar2 = (fVar6 + fVar7 * (fVar7 * 0.24279079 + 0.40000972) +
                   fVar5 * (fVar7 * 0.28498787 + 0.6666666)) * fVar2 + ((fVar4 - fVar8) - fVar6);
  return fVar3 * 0.3010292 +
         fVar8 * 0.43432617 +
         fVar2 * 0.43432617 + (fVar2 + fVar8) * -3.168997e-05 + fVar3 * 7.903415e-07;
}

