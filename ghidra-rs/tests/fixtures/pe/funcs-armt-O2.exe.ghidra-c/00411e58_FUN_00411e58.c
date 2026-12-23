
undefined4 FUN_00411e58(void)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  uint in_fpscr;
  double in_d0;
  double dVar7;
  double dVar8;
  double dVar9;
  double dVar10;
  double dVar11;
  double dVar12;
  
  uVar3 = (uint)((ulonglong)in_d0 >> 0x20);
  iVar6 = SUB84(in_d0,0);
  if (uVar3 + 0xc0120000 < 0x30900) {
    if (iVar6 == 0 && uVar3 == 0x3ff00000) {
      return 0;
    }
    dVar7 = in_d0 + -1.0;
    dVar8 = (dVar7 + dVar7 * 134217728.0) - dVar7 * 134217728.0;
    dVar9 = dVar7 * dVar7;
    dVar11 = dVar7 * dVar9;
    dVar10 = dVar8 * dVar8 * -0.5;
    dVar12 = dVar7 + dVar10;
    return SUB84(dVar12 + dVar10 + (dVar7 - dVar12) + (dVar7 + dVar8) * (dVar7 - dVar8) * -0.5 +
                          dVar11 * (dVar7 * -0.24999999999998432 + 0.3333333333333352 +
                                    dVar9 * 0.19999999999320328 +
                                   dVar11 * (dVar7 * 0.14285715076560868 + -0.16666666669929706 +
                                             dVar9 * -0.12499997863982555 +
                                            dVar11 * (dVar7 * -0.10000486757818193 +
                                                      0.11110712032936046 +
                                                      dVar9 * 0.09181994006195467 +
                                                     dVar11 * -0.08328363062289341))),0);
  }
  if (uVar3 + 0x80100000 < 0x80200000) {
    in_fpscr = in_fpscr & 0xfffffff;
    if (in_d0 == 0.0) {
      return SUB84(-1.0 / (in_d0 * in_d0),0);
    }
    if (uVar3 == 0x7ff00000 && iVar6 == 0) goto LAB_00411f28;
    if (((longlong)in_d0 < 0) || ((uVar3 & 0x7ff00000) == 0x7ff00000)) {
      return SUB84((in_d0 - in_d0) / 0.0,0);
    }
    iVar6 = SUB84(in_d0 * 4503599627370496.0,0);
    uVar3 = (int)((ulonglong)(in_d0 * 4503599627370496.0) >> 0x20) + 0xfcc00000;
  }
  uVar4 = uVar3 + 0xc01a0000;
  uVar5 = (uVar4 & 0xfffff) >> 0xd;
  iVar1 = uVar5 * 0x10;
  iVar2 = uVar5 * 0x10;
  dVar8 = (double)VectorSignedToFloat((int)uVar4 >> 0x14,(byte)(in_fpscr >> 0x16) & 3);
  dVar11 = *(double *)(&DAT_0042f090 + iVar2) + dVar8 * 0.6931471805598903;
  dVar7 = *(double *)(&DAT_0042f088 + iVar2) *
          (((double)CONCAT44(uVar3 - (uVar4 & 0xfff00000),iVar6) -
           *(double *)(&DAT_0042f888 + iVar1)) - *(double *)(&DAT_0042f890 + iVar1));
  dVar9 = dVar11 + dVar7;
  dVar10 = dVar7 * dVar7;
  in_d0 = dVar9 + dVar7 + (dVar11 - dVar9) + dVar8 * 5.497923018708371e-14 +
                  dVar10 * -0.5000000000000001 +
                  dVar7 * dVar10 *
                  (dVar7 * -0.2499999999622955 + 0.33333333331825593 +
                  dVar10 * (dVar7 * -0.16667054827627667 + 0.20000304511814496));
LAB_00411f28:
  return SUB84(in_d0,0);
}

