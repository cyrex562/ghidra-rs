
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140009cd0(float10 *param_1,float10 *param_2,float10 *param_3,int param_4)

{
  bool bVar1;
  float10 fVar2;
  float10 fVar3;
  float10 fVar4;
  float10 fVar5;
  float10 fVar6;
  
  fVar5 = *param_3;
  fVar6 = *param_2;
  fVar2 = ABS(fVar6);
  if (fVar2 < _DAT_14002a750) {
    bVar1 = false;
  }
  else {
    fVar3 = -fVar6;
    fVar4 = fVar6;
    if (fVar6 < fVar3) {
      fVar4 = fVar3;
      fVar5 = -fVar5;
    }
    bVar1 = fVar6 < fVar3;
    fVar6 = (_DAT_14002a760 - fVar4) + (_DAT_14002a770 - fVar5);
    fVar5 = (float10)0;
  }
  fVar4 = fVar6 * fVar6;
  fVar3 = fVar4 * fVar4;
  fVar4 = _DAT_14002a810 * fVar6 * fVar4 +
          fVar5 + (((_DAT_14002a800 +
                    (((((fVar3 * (float10)-3.260907673505018e-06 + (float10)2.4196006108814377e-06)
                        * fVar3 + (float10)3.844016574730316e-05) * fVar3 +
                      (float10)0.00023907843576635544) * fVar3 + (float10)0.0014558334756312418) *
                     fVar3 + (float10)0.008863235525661959) * fVar3) * fVar4 +
                   ((((((fVar3 * (float10)2.326131314255941e-06 + (float10)7.829345693813284e-06) *
                        fVar3 + (float10)1.8082171885432524e-05) * fVar3 +
                      (float10)9.71546256565389e-05) * fVar3 + (float10)0.0005900353870086226) *
                     fVar3 + (float10)0.003592128111378653) * fVar3 + (float10)0.021869488536312216)
                   * fVar3 + _DAT_14002a7c0) * fVar6 * fVar4 + fVar5) * fVar4;
  fVar5 = fVar6 + fVar4;
  if (fVar2 < _DAT_14002a750) {
    if (param_4 == 0) {
      *param_1 = fVar5;
      return;
    }
    fVar2 = fVar5 + (float10)4.2949673e+09 + (float10)-4.2949673e+09;
    fVar5 = -(float10)1 / fVar5;
    fVar3 = (float10)4.2949673e+09 + fVar5 + (float10)-4.2949673e+09;
    *param_1 = fVar5 * ((fVar4 - (fVar2 - fVar6)) * fVar3 + fVar2 * fVar3 + (float10)1) + fVar3;
    return;
  }
  fVar2 = (float10)(param_4 * -2 + 1);
  fVar6 = (fVar4 - (fVar5 * fVar5) / (fVar5 + fVar2)) + fVar6;
  fVar2 = fVar2 - (fVar6 + fVar6);
  if (bVar1) {
    fVar2 = -fVar2;
  }
  *param_1 = fVar2;
  return;
}

