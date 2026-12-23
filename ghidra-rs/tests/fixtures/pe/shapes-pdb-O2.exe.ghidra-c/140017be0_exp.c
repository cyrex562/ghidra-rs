
double __cdecl exp(double param_1)

{
  uint uVar1;
  int iVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  
  if (NAN(param_1)) {
    return param_1;
  }
  uVar1 = (uint)((ulonglong)param_1 >> 0x20);
  iVar2 = (int)uVar1 >> 0x1f;
  uVar1 = uVar1 & 0x7fffffff;
  if (uVar1 < 0x4086232b) {
    if (uVar1 < 0x3fd62e43) {
      if (uVar1 < 0x3e300001) {
        return param_1 + 1.0;
      }
      iVar2 = 0;
      dVar4 = 0.0;
      dVar3 = param_1;
      goto LAB_140017cde;
    }
    if (0x3ff0a2b2 < uVar1) goto LAB_140017c9b;
    iVar2 = (-iVar2 ^ 1U) + iVar2;
  }
  else {
    if (0x7ff00000 < uVar1) {
      return param_1;
    }
    if (709.782712893384 < param_1) {
      return param_1 * 8.98846567431158e+307;
    }
    if ((param_1 < -708.3964185322641) && (param_1 < -745.1332191019411)) {
      return 0.0;
    }
LAB_140017c9b:
    iVar2 = (int)(param_1 * 1.4426950408889634 +
                 *(double *)(&DAT_140033338 + ((longlong)param_1 >> 0x3f) * -8));
  }
  param_1 = param_1 + (double)iVar2 * -0.6931471803691238;
  dVar4 = (double)iVar2 * 1.9082149292705877e-10;
  dVar3 = param_1 - dVar4;
LAB_140017cde:
  dVar5 = dVar3 * dVar3;
  dVar5 = dVar3 - ((((dVar5 * 4.1381367970572385e-08 + -1.6533902205465252e-06) * dVar5 +
                    6.613756321437934e-05) * dVar5 + -0.0027777777777015593) * dVar5 +
                  0.16666666666666602) * dVar5;
  dVar3 = ((dVar3 * dVar5) / (2.0 - dVar5) - dVar4) + param_1 + 1.0;
  if (iVar2 == 0) {
    return dVar3;
  }
  dVar3 = ldexp__func_38(dVar3,iVar2);
  return dVar3;
}

