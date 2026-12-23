
double __cdecl log10(double param_1)

{
  int iVar1;
  double dVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  int local_28;
  int iStack_24;
  int iStack_14;
  
  iStack_24 = (int)((ulonglong)param_1 >> 0x20);
  local_28 = SUB84(param_1,0);
  if ((longlong)param_1 < 0x10000000000000) {
    if ((param_1 == 0.0) && (!NAN(param_1))) {
      return -1.0 / (param_1 * param_1);
    }
    if ((longlong)param_1 < 0) {
      return (param_1 - param_1) / 0.0;
    }
    iVar1 = -0x435;
    iStack_14 = (int)((ulonglong)(param_1 * 18014398509481984.0) >> 0x20);
  }
  else {
    if (0x7fefffffffffffff < (ulonglong)param_1) {
      return param_1;
    }
    iVar1 = -0x3ff;
    iStack_14 = iStack_24;
    if ((iStack_24 == 0x3ff00000) && (iStack_14 = 0x3ff00000, local_28 == 0)) {
      return 0.0;
    }
  }
  dVar2 = (double)CONCAT44((iStack_14 + 0x95f62U & 0xfffff) + 0x3fe6a09e,local_28) + -1.0;
  dVar4 = dVar2 / (dVar2 + 2.0);
  dVar3 = dVar2 * 0.5 * dVar2;
  dVar7 = dVar4 * dVar4;
  dVar5 = dVar7 * dVar7;
  dVar6 = (double)((ulonglong)(dVar2 - dVar3) & 0xffffffff00000000);
  dVar5 = (dVar7 * (((dVar5 * 0.14798198605116586 + 0.1818357216161805) * dVar5 + 0.2857142874366239
                    ) * dVar5 + 0.6666666666666735) +
           dVar5 * ((dVar5 * 0.15313837699209373 + 0.22222198432149784) * dVar5 + 0.3999999999940942
                   ) + dVar3) * dVar4 + ((dVar2 - dVar6) - dVar3);
  dVar2 = (double)(int)((iStack_14 + 0x95f62U >> 0x14) + iVar1);
  dVar3 = dVar2 * 0.30102999566361177;
  dVar4 = dVar3 + dVar6 * 0.4342944818781689;
  return (dVar6 + dVar5) * 2.5082946711645275e-11 + dVar2 * 3.694239077158931e-13 +
         dVar5 * 0.4342944818781689 + (dVar3 - dVar4) + dVar6 * 0.4342944818781689 + dVar4;
}

