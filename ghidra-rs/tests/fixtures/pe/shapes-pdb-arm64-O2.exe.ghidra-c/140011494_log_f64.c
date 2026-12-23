
double log_f64(double param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  
  if ((longlong)param_1 + 0xc012000000000000U >> 0x28 < 0x309) {
    if (param_1 == 1.0) {
      return 0.0;
    }
    dVar3 = param_1 + -1.0;
    dVar5 = dVar3 * dVar3;
    dVar7 = dVar3 * dVar5;
    dVar4 = (dVar3 + dVar3 * 134217728.0) - dVar3 * 134217728.0;
    dVar6 = dVar4 * dVar4 * -0.5;
    dVar8 = dVar3 + dVar6;
    return dVar8 + dVar7 * (dVar3 * -0.24999999999998432 + 0.3333333333333352 +
                            dVar5 * 0.19999999999320328 +
                           dVar7 * (dVar3 * 0.14285715076560868 + -0.16666666669929706 +
                                    dVar5 * -0.12499997863982555 +
                                   dVar7 * (dVar3 * -0.10000486757818193 + 0.11110712032936046 +
                                            dVar5 * 0.09181994006195467 +
                                           dVar7 * -0.08328363062289341))) +
                   dVar6 + (dVar3 - dVar8) + (dVar3 + dVar4) * (dVar3 - dVar4) * -0.5;
  }
  if ((longlong)param_1 + 0x8010000000000000U >> 0x35 < 0x401) {
    if (param_1 == 0.0) {
      return -1.0 / (param_1 * param_1);
    }
    if (param_1 == INFINITY) {
      return INFINITY;
    }
    if (((longlong)param_1 < 0) || (((ulonglong)param_1 & 0x7ff0000000000000) == 0x7ff0000000000000)
       ) {
      return (param_1 - param_1) / 0.0;
    }
    param_1 = (double)((longlong)(param_1 * 4503599627370496.0) + -0x340000000000000);
  }
  uVar1 = (longlong)param_1 + 0xc01a000000000000;
  uVar2 = uVar1 >> 0x29 & 0x7f0;
  dVar5 = (double)(int)((longlong)uVar1 >> 0x34);
  dVar4 = *(double *)(&DAT_140028a40 + uVar2) + dVar5 * 0.6931471805598903;
  dVar3 = *(double *)(&DAT_140028a38 + uVar2) *
          (((double)((longlong)param_1 - (uVar1 & 0xfff0000000000000)) -
           *(double *)(&DAT_140029238 + uVar2)) - *(double *)(&DAT_140029240 + uVar2));
  dVar6 = dVar4 + dVar3;
  dVar8 = dVar3 * dVar3;
  return dVar6 + dVar5 * 5.497923018708371e-14 + dVar3 + (dVar4 - dVar6) +
                 dVar8 * -0.5000000000000001 +
                 dVar3 * dVar8 *
                 (dVar3 * -0.2499999999622955 + 0.33333333331825593 +
                 dVar8 * (dVar3 * -0.16667054827627667 + 0.20000304511814496));
}

