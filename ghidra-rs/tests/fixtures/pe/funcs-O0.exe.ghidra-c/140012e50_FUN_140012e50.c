
undefined4 FUN_140012e50(double param_1)

{
  double dVar1;
  uint uVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  
  if (((uint)((ulonglong)param_1 >> 0x28) + 0xc01200 & 0xffffff) < 0x309) {
    if (param_1 == 1.0) {
      return 0;
    }
    dVar1 = param_1 + -1.0;
    dVar7 = (dVar1 + dVar1 * 134217728.0) - dVar1 * 134217728.0;
    dVar3 = dVar1 * dVar1;
    dVar6 = dVar1 * dVar3;
    dVar5 = dVar7 * dVar7 * -0.5;
    dVar4 = dVar1 + dVar5;
    return SUB84((dVar7 + dVar1) * (dVar1 - dVar7) * -0.5 + (dVar1 - dVar4) + dVar5 +
                 ((dVar6 * (dVar6 * -0.08328363062289341 +
                           dVar3 * 0.09181994006195467 +
                           dVar1 * -0.10000486757818193 + 0.11110712032936046) +
                  dVar1 * 0.14285715076560868 + -0.16666666669929706 + dVar3 * -0.12499997863982555)
                  * dVar6 +
                 dVar3 * 0.19999999999320328 + dVar1 * -0.24999999999998432 + 0.3333333333333352) *
                 dVar6 + dVar4,0);
  }
  if ((uint)((ulonglong)((longlong)param_1 + -0x7ff0000000000000) >> 0x35) < 0x401) {
    if ((param_1 == 0.0) && (!NAN(param_1))) {
      return SUB84(-1.0 / (param_1 * param_1),0);
    }
    if (param_1 == INFINITY) {
      return 0;
    }
    if ((longlong)param_1 < 0 || ((ulonglong)param_1 & 0x7ff0000000000000) == 0x7ff0000000000000) {
      return SUB84((param_1 - param_1) / 0.0,0);
    }
    param_1 = (double)((longlong)(param_1 * 4503599627370496.0) + -0x340000000000000);
  }
  uVar2 = ((uint)((ulonglong)param_1 >> 0x2d) + 0x600d0 & 0x7f) << 4;
  dVar3 = (((double)((longlong)param_1 -
                    ((longlong)param_1 + 0xc01a000000000000U & 0xfff0000000000000)) -
           *(double *)(&DAT_140031160 + uVar2)) - *(double *)(&DAT_140031168 + uVar2)) *
          *(double *)(&DAT_140030960 + uVar2);
  dVar1 = (double)((int)(short)((uint)((longlong)param_1 + 0xc01a000000000000U >> 0x34) << 4) >> 4);
  dVar5 = dVar1 * 0.6931471805598903 + *(double *)(&DAT_140030968 + uVar2);
  dVar4 = dVar5 + dVar3;
  dVar6 = dVar3 * dVar3;
  return SUB84(((dVar3 * -0.16667054827627667 + 0.20000304511814496) * dVar6 +
               dVar3 * -0.2499999999622955 + 0.33333333331825593) * dVar3 * dVar6 +
               dVar6 * -0.5000000000000001 + dVar1 * 5.497923018708371e-14 + (dVar5 - dVar4) + dVar3
               + dVar4,0);
}

