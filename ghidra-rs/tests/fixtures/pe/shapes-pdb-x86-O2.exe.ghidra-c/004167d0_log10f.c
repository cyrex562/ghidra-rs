
float __cdecl log10f(float param_1)

{
  int iVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  
  if ((int)param_1 < 0x800000) {
    fVar3 = 0.0;
    if ((param_1 != 0.0) || (NAN(param_1))) {
      if (-1 < (int)param_1) {
        param_1 = param_1 * 33554432.0;
        iVar1 = -0x98;
        goto LAB_00416842;
      }
      fVar2 = param_1 - param_1;
    }
    else {
      fVar3 = param_1 * param_1;
      fVar2 = -1.0;
    }
    fVar2 = fVar2 / fVar3;
  }
  else {
    if (0x7f7fffff < (uint)param_1) {
      return param_1;
    }
    iVar1 = -0x7f;
    if (param_1 == 1.0) {
      return 0.0;
    }
LAB_00416842:
    fVar3 = (float)(((int)param_1 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
    fVar2 = fVar3 / (fVar3 + 2.0);
    fVar6 = fVar2 * fVar2;
    fVar4 = fVar6 * fVar6;
    fVar5 = fVar3 * 0.5 * fVar3;
    fVar7 = (float)((uint)(fVar3 - fVar5) & 0xfffff000);
    fVar2 = (fVar5 + fVar4 * (fVar4 * 0.24279079 + 0.40000972) +
                     fVar6 * (fVar4 * 0.28498787 + 0.6666666)) * fVar2 + ((fVar3 - fVar7) - fVar5);
    fVar3 = (float)(int)(((int)param_1 + 0x4afb0dU >> 0x17) + iVar1);
    fVar2 = fVar3 * 0.3010292 +
            fVar7 * 0.43432617 +
            fVar2 * 0.43432617 + (fVar2 + fVar7) * -3.168997e-05 + fVar3 * 7.903415e-07;
  }
  return fVar2;
}

