
double FUN_1400242e0(double param_1)

{
  int iVar1;
  uint uVar2;
  undefined *puVar3;
  ulonglong uVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  
  if (NAN(param_1)) {
    return param_1;
  }
  uVar2 = (uint)((ulonglong)param_1 >> 0x20);
  iVar1 = (int)uVar2 >> 0x1f;
  uVar2 = uVar2 & 0x7fffffff;
  puVar3 = (undefined *)(ulonglong)uVar2;
  if (uVar2 < 0x4086232b) {
    if (uVar2 < 0x3fd62e43) {
      if (uVar2 < 0x3e300001) {
        return param_1 + 1.0;
      }
      uVar4 = 0;
      dVar6 = 0.0;
      dVar5 = param_1;
      goto LAB_1400243de;
    }
    if (0x3ff0a2b2 < uVar2) goto LAB_14002439b;
    uVar2 = (-iVar1 ^ 1U) + iVar1;
  }
  else {
    if (0x7ff00000 < uVar2) {
      return param_1;
    }
    if (709.782712893384 < param_1) {
      return param_1 * 8.98846567431158e+307;
    }
    if ((param_1 < -708.3964185322641) && (param_1 < -745.1332191019411)) {
      return 0.0;
    }
LAB_14002439b:
    puVar3 = &DAT_1400600b8;
    uVar2 = (uint)(param_1 * 1.4426950408889634 +
                  *(double *)(&DAT_1400600b8 + ((longlong)param_1 >> 0x3f) * -8));
  }
  uVar4 = (ulonglong)uVar2;
  param_1 = param_1 + (double)(int)uVar2 * -0.6931471803691238;
  dVar6 = (double)(int)uVar2 * 1.9082149292705877e-10;
  dVar5 = param_1 - dVar6;
LAB_1400243de:
  dVar7 = dVar5 * dVar5;
  dVar7 = dVar5 - ((((dVar7 * 4.1381367970572385e-08 + -1.6533902205465252e-06) * dVar7 +
                    6.613756321437934e-05) * dVar7 + -0.0027777777777015593) * dVar7 +
                  0.16666666666666602) * dVar7;
  if ((int)uVar4 == 0) {
    return ((dVar5 * dVar7) / (2.0 - dVar7) - dVar6) + param_1 + 1.0;
  }
  dVar5 = FUN_140016d60(puVar3,uVar4);
  return dVar5;
}

