
double FUN_14000ea98(double param_1)

{
  ulonglong uVar1;
  double dVar2;
  double dVar3;
  double dVar4;
  
  uVar1 = (ulonglong)param_1 >> 0x34 & 0x7ff;
  if (0x432 < uVar1) {
    return param_1;
  }
  dVar2 = ABS(param_1);
  if (uVar1 < 0x3fe) {
    return param_1 * 0.0;
  }
  dVar4 = (dVar2 + 4503599627370496.0 + -4503599627370496.0) - dVar2;
  if (dVar4 <= 0.5) {
    dVar3 = dVar2 + dVar4;
    if (-0.5 < dVar4) goto LAB_14000eb20;
    dVar3 = 1.0;
  }
  else {
    dVar3 = -1.0;
  }
  dVar3 = dVar2 + dVar4 + dVar3;
LAB_14000eb20:
  dVar2 = -dVar3;
  if (-1 < (longlong)param_1) {
    dVar2 = dVar3;
  }
  return dVar2;
}

