
double exp_f64(double param_1)

{
  int iVar1;
  ulonglong uVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  
  if (NAN(param_1)) goto LAB_140015540;
  uVar2 = (ulonglong)param_1 >> 0x20 & 0x7fffffff;
  if (uVar2 < 0x4086232b) {
    if (0x3fd62e42 < uVar2) {
      if (0x3ff0a2b2 < uVar2) goto LAB_140015458;
      iVar1 = (int)((longlong)param_1 >> 0x3f);
      iVar1 = (-iVar1 ^ 1U) + iVar1;
      goto LAB_140015478;
    }
    if (uVar2 < 0x3e300001) {
      return param_1 + 1.0;
    }
    iVar1 = 0;
    dVar4 = 0.0;
    dVar3 = param_1;
  }
  else {
    if (0x7ff00000 < uVar2) goto LAB_140015540;
    if (709.782712893384 < param_1) {
      return param_1 * 8.98846567431158e+307;
    }
    if ((param_1 < -708.3964185322641) && (param_1 < -745.1332191019411)) {
      return 0.0;
    }
LAB_140015458:
    iVar1 = (int)(param_1 * 1.4426950408889634 +
                 *(double *)(&DAT_14002c328 + ((longlong)param_1 >> 0x3f) * -8));
LAB_140015478:
    dVar4 = (double)iVar1 * 1.9082149292705877e-10;
    param_1 = param_1 + (double)iVar1 * -0.6931471803691238;
    dVar3 = param_1 - dVar4;
  }
  dVar5 = dVar3 * dVar3;
  dVar5 = dVar3 - dVar5 * (dVar5 * (dVar5 * (dVar5 * (dVar5 * 4.1381367970572385e-08 +
                                                     -1.6533902205465252e-06) +
                                            6.613756321437934e-05) + -0.0027777777777015593) +
                          0.16666666666666602);
  param_1 = param_1 + ((dVar3 * dVar5) / (2.0 - dVar5) - dVar4) + 1.0;
  if (iVar1 != 0) {
    dVar3 = ldexp__func_35(param_1,iVar1);
    return dVar3;
  }
LAB_140015540:
  return param_1;
}

