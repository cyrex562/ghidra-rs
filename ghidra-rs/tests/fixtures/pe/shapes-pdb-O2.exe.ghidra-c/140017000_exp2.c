
double __cdecl exp2(double param_1)

{
  double dVar1;
  uint uVar2;
  uint uVar3;
  
  if (NAN(param_1)) {
    return NAN;
  }
  uVar2 = (uint)((ulonglong)param_1 >> 0x20) & 0x7fffffff;
  if (uVar2 < 0x408ff000) {
    if (0x3c8fffff < uVar2) {
LAB_1400170d6:
      uVar2 = SUB84(param_1 + 26388279066624.0,0) + 0x80;
      uVar3 = (uVar2 & 0xff) << 4;
      dVar1 = (param_1 - (param_1 + 26388279066624.0 + -26388279066624.0)) -
              *(double *)(&DAT_140032338 + uVar3);
      dVar1 = ldexp__func_38(((((dVar1 * 0.0013333559164630223 + 0.009618129842126066) * dVar1 +
                               0.0555041086648214) * dVar1 + 0.2402265069591) * dVar1 +
                             0.6931471805599453) * *(double *)(&DAT_140032330 + uVar3) * dVar1 +
                             *(double *)(&DAT_140032330 + uVar3),(int)uVar2 >> 8);
      return dVar1;
    }
    dVar1 = param_1 + 1.0;
  }
  else if ((longlong)param_1 < 0 || uVar2 < 0x40900000) {
    if (0x7fefffff < uVar2) {
      return -1.0 / param_1;
    }
    if ((-1 < (longlong)param_1) || (dVar1 = 0.0, -1075.0 < param_1)) goto LAB_1400170d6;
  }
  else {
    dVar1 = param_1 * 8.98846567431158e+307;
  }
  return dVar1;
}

