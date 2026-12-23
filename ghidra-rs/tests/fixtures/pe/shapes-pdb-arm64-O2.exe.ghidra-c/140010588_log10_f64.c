
double log10_f64(double param_1)

{
  int iVar1;
  int iVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  
  if ((longlong)param_1 < 0x10000000000000) {
    if (param_1 != 0.0) {
      if ((longlong)param_1 < 0) {
        return (param_1 - param_1) / 0.0;
      }
      iVar1 = -0x435;
      iVar2 = (int)((ulonglong)(param_1 * 18014398509481984.0) >> 0x20);
LAB_14001060c:
      dVar4 = (double)((ulonglong)param_1 & 0xffffffff |
                      (ulonglong)((iVar2 + 0x95f62U & 0xfffff) + 0x3fe6a09e) << 0x20) + -1.0;
      dVar5 = dVar4 / (dVar4 + 2.0);
      dVar6 = dVar5 * dVar5;
      dVar8 = dVar6 * dVar6;
      dVar7 = dVar4 * dVar4 * 0.5;
      dVar3 = (double)((ulonglong)(dVar4 - dVar7) & 0xffffffff00000000);
      dVar4 = ((dVar4 - dVar3) - dVar7) +
              dVar5 * (dVar7 + dVar8 * ((dVar8 * 0.15313837699209373 + 0.22222198432149784) * dVar8
                                       + 0.3999999999940942) +
                               dVar6 * (((dVar8 * 0.14798198605116586 + 0.1818357216161805) * dVar8
                                        + 0.2857142874366239) * dVar8 + 0.6666666666666735));
      dVar5 = (double)(int)(iVar1 + (iVar2 + 0x95f62U >> 0x14));
      dVar6 = dVar5 * 0.30102999566361177;
      dVar7 = dVar6 + dVar3 * 0.4342944818781689;
      return dVar7 + dVar3 * 0.4342944818781689 + (dVar6 - dVar7) +
                     dVar4 * 0.4342944818781689 +
                     dVar5 * 3.694239077158931e-13 + (dVar4 + dVar3) * 2.5082946711645275e-11;
    }
    dVar3 = -1.0 / (param_1 * param_1);
  }
  else {
    dVar3 = param_1;
    if ((ulonglong)param_1 >> 0x34 < 0x7ff) {
      iVar2 = (int)((ulonglong)param_1 >> 0x20);
      iVar1 = -0x3ff;
      if (((ulonglong)param_1 >> 0x20 != 0x3ff00000) ||
         (dVar3 = 0.0, ((ulonglong)param_1 & 0xffffffff) != 0)) goto LAB_14001060c;
    }
  }
  return dVar3;
}

