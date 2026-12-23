
double exp2_f64(double param_1)

{
  longlong lVar1;
  int iVar2;
  uint uVar3;
  double dVar4;
  
  if (NAN(param_1)) {
    dVar4 = NAN;
  }
  else {
    uVar3 = (uint)((ulonglong)param_1 >> 0x20) & 0x7fffffff;
    if (uVar3 < 0x408ff000) {
      if (0x3c8 < uVar3 >> 0x14) {
LAB_140014c4c:
        iVar2 = SUB84(param_1 + 26388279066624.0,0) + 0x80;
        lVar1 = (ulonglong)(iVar2 * 2 & 0x1fe) * 8;
        dVar4 = (param_1 - (param_1 + 26388279066624.0 + -26388279066624.0)) -
                *(double *)(&DAT_14002aab0 + lVar1);
        dVar4 = ldexp__func_35(*(double *)(&DAT_14002aaa8 + lVar1) +
                               *(double *)(&DAT_14002aaa8 + lVar1) * dVar4 *
                               (dVar4 * (dVar4 * (dVar4 * (dVar4 * 0.0013333559164630223 +
                                                          0.009618129842126066) + 0.0555041086648214
                                                 ) + 0.2402265069591) + 0.6931471805599453),
                               iVar2 >> 8);
        return dVar4;
      }
      dVar4 = param_1 + 1.0;
    }
    else if (((longlong)param_1 < 0) || (uVar3 < 0x40900000)) {
      if (uVar3 >> 0x14 < 0x7ff) {
        if ((-1 < (longlong)param_1) || (dVar4 = 0.0, -1075.0 < param_1)) goto LAB_140014c4c;
      }
      else {
        dVar4 = -1.0 / param_1;
      }
    }
    else {
      dVar4 = param_1 * 8.98846567431158e+307;
    }
  }
  return dVar4;
}

