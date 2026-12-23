
double __cdecl log(double param_1)

{
  uint uVar1;
  int iVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  undefined4 local_38;
  int iStack_34;
  uint uStack_2c;
  
  uStack_2c = (uint)((ulonglong)param_1 >> 0x20);
  if (uStack_2c + 0xc0120000 >> 8 < 0x309) {
    if (param_1 == 1.0) {
      return 0.0;
    }
    dVar3 = param_1 + -1.0;
    dVar4 = dVar3 * dVar3;
    dVar6 = (dVar3 + dVar3 * 134217728.0) - dVar3 * 134217728.0;
    dVar5 = dVar3 * dVar4;
    dVar8 = dVar6 * dVar6 * -0.5;
    dVar7 = dVar3 + dVar8;
    return (dVar6 + dVar3) * (dVar3 - dVar6) * -0.5 + (dVar3 - dVar7) + dVar8 +
           ((dVar5 * (dVar5 * -0.08328363062289341 +
                     dVar4 * 0.09181994006195467 +
                     dVar3 * -0.10000486757818193 + 0.11110712032936046) +
            dVar3 * 0.14285715076560868 + -0.16666666669929706 + dVar4 * -0.12499997863982555) *
            dVar5 + dVar4 * 0.19999999999320328 + dVar3 * -0.24999999999998432 + 0.3333333333333352)
           * dVar5 + dVar7;
  }
  if (uStack_2c + 0x80100000 >> 0x15 < 0x401) {
    if ((param_1 == 0.0) && (!NAN(param_1))) {
      return -1.0 / (param_1 * param_1);
    }
    if (param_1 == INFINITY) {
      return INFINITY;
    }
    if (((longlong)param_1 < 0) || ((uStack_2c & 0x7ff00000) == 0x7ff00000)) {
      return (param_1 - param_1) / 0.0;
    }
    local_38 = SUB84(param_1 * 4503599627370496.0,0);
    iStack_34 = (int)((ulonglong)(param_1 * 4503599627370496.0) >> 0x20);
    param_1 = (double)CONCAT44(iStack_34 + -0x3400000,local_38);
  }
  uVar1 = (uint)((ulonglong)param_1 >> 0x20);
  iVar2 = ((uVar1 >> 0xd) + 0x600d0 & 0x7f) * 0x10;
  dVar3 = (double)((int)(uVar1 + 0xc01a0000) >> 0x14);
  dVar6 = dVar3 * 0.6931471805598903 + *(double *)(&DAT_0043cb98 + iVar2);
  dVar4 = (((double)CONCAT44(uVar1 - (uVar1 + 0xc01a0000 & 0xfff00000),SUB84(param_1,0)) -
           *(double *)(&DAT_0043d390 + iVar2)) - *(double *)(&DAT_0043d398 + iVar2)) *
          *(double *)(&DAT_0043cb90 + iVar2);
  dVar5 = dVar6 + dVar4;
  dVar7 = dVar4 * dVar4;
  return ((dVar4 * -0.16667054827627667 + 0.20000304511814496) * dVar7 +
         dVar4 * -0.2499999999622955 + 0.33333333331825593) * dVar4 * dVar7 +
         dVar7 * -0.5000000000000001 + dVar3 * 5.497923018708371e-14 + (dVar6 - dVar5) + dVar4 +
         dVar5;
}

