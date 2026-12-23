
undefined1  [16] FUN_1400126b4(undefined1 param_1 [16],double param_2,double param_3)

{
  int iVar1;
  int iVar2;
  double dVar3;
  uint uVar4;
  ulonglong uVar5;
  int iVar6;
  int iVar7;
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  double dVar13;
  double dVar14;
  double dVar15;
  double dVar16;
  double dVar17;
  double dVar18;
  
  dVar3 = param_1._0_8_;
  if ((((ulonglong)dVar3 >> 0x34 & 0x7ff) < 0x7ff) && (((ulonglong)param_2 >> 0x34 & 0x7ff) < 0x7ff)
     ) {
    if (0x7fe < ((ulonglong)param_3 >> 0x34 & 0x7ff)) goto LAB_14001271c;
    if ((dVar3 != 0.0) && (param_2 != 0.0)) {
      if (param_3 == 0.0) {
        param_3 = dVar3 * param_2;
        goto LAB_14001271c;
      }
      uVar4 = param_1._4_4_ >> 0x14 & 0x7ff;
      if (uVar4 == 0x7ff) {
LAB_140012784:
        iVar7 = 0;
      }
      else if (uVar4 == 0) {
        if (((ulonglong)dVar3 & 0xfffffffffffff) == 0) goto LAB_140012784;
        uVar4 = (uint)LZCOUNT((longlong)dVar3 << 0xc);
        uVar5 = (longlong)dVar3 << ((ulonglong)(uVar4 + 1) & 0x3f) & 0xfffffffffffff;
        if (0x32 < (uVar4 & 0x3f)) {
          uVar5 = 0;
        }
        dVar3 = (double)((ulonglong)dVar3 & 0x8000000000000000 | uVar5 | 0x3fe0000000000000);
        iVar7 = -0x3fe - uVar4;
      }
      else {
        iVar7 = uVar4 - 0x3fe;
        dVar3 = (double)((ulonglong)dVar3 & 0x800fffffffffffff | 0x3fe0000000000000);
      }
      uVar4 = (uint)((ulonglong)param_2 >> 0x34) & 0x7ff;
      if (uVar4 == 0x7ff) {
LAB_1400127ec:
        iVar6 = 0;
      }
      else if (uVar4 == 0) {
        if (((ulonglong)param_2 & 0xfffffffffffff) == 0) goto LAB_1400127ec;
        uVar4 = (uint)LZCOUNT((longlong)param_2 << 0xc);
        uVar5 = (longlong)param_2 << ((ulonglong)(uVar4 + 1) & 0x3f) & 0xfffffffffffff;
        if (0x32 < (uVar4 & 0x3f)) {
          uVar5 = 0;
        }
        param_2 = (double)((ulonglong)param_2 & 0x8000000000000000 | uVar5 | 0x3fe0000000000000);
        iVar6 = -0x3fe - uVar4;
      }
      else {
        iVar6 = uVar4 - 0x3fe;
        param_2 = (double)((ulonglong)param_2 & 0x800fffffffffffff | 0x3fe0000000000000);
      }
      uVar4 = (uint)((ulonglong)param_3 >> 0x34) & 0x7ff;
      if (uVar4 == 0x7ff) {
LAB_140012854:
        iVar2 = 0;
      }
      else if (uVar4 == 0) {
        if (((ulonglong)param_3 & 0xfffffffffffff) == 0) goto LAB_140012854;
        uVar4 = (uint)LZCOUNT((longlong)param_3 << 0xc);
        uVar5 = (longlong)param_3 << ((ulonglong)(uVar4 + 1) & 0x3f) & 0xfffffffffffff;
        if (0x32 < (uVar4 & 0x3f)) {
          uVar5 = 0;
        }
        param_3 = (double)((ulonglong)param_3 & 0x8000000000000000 | uVar5 | 0x3fe0000000000000);
        iVar2 = -0x3fe - uVar4;
      }
      else {
        iVar2 = uVar4 - 0x3fe;
        param_3 = (double)((ulonglong)param_3 & 0x800fffffffffffff | 0x3fe0000000000000);
      }
      uVar4 = iVar6 + iVar7;
      auVar9._8_8_ = 0;
      auVar9._0_8_ = param_3;
      if ((int)(uVar4 - iVar2) < 0x6b) {
        auVar9 = FUN_1400081e8(auVar9,-(uVar4 - iVar2));
        dVar15 = auVar9._0_8_;
      }
      else {
        dVar15 = (double)((ulonglong)param_3 ^
                         ((ulonglong)param_3 ^ 0x10000000000000) & 0x7ff8000000000000);
      }
      dVar16 = dVar3 * 134217729.0 + (dVar3 - dVar3 * 134217729.0);
      dVar13 = param_2 * 134217729.0 + (param_2 - param_2 * 134217729.0);
      dVar17 = (dVar3 - dVar16) * dVar13 + dVar16 * (param_2 - dVar13);
      dVar14 = dVar16 * dVar13 + dVar17;
      dVar18 = dVar14 + dVar15;
      dVar3 = (dVar3 - dVar16) * (param_2 - dVar13) + dVar17 + (dVar16 * dVar13 - dVar14);
      if (dVar18 != 0.0) {
        dVar13 = (dVar15 - (dVar18 - dVar14)) + (dVar14 - (dVar18 - (dVar18 - dVar14)));
        dVar15 = dVar3 + dVar13;
        dVar3 = (dVar3 - (dVar15 - dVar13)) + (dVar13 - (dVar15 - (dVar15 - dVar13)));
        if ((dVar3 != 0.0) && (((ulonglong)dVar15 & 1) == 0)) {
          dVar15 = (double)(((ulonglong)dVar15 | 1) -
                           (((ulonglong)dVar3 ^ (ulonglong)dVar15) >> 0x3e));
        }
        dVar3 = ABS(dVar18);
        uVar5 = (ulonglong)dVar18 >> 0x34 & 0x7ff;
        iVar7 = -0x80000000;
        if ((ulonglong)dVar3 < 0x7ff0000000000001) {
          iVar7 = 0x7fffffff;
        }
        iVar2 = (int)uVar5;
        iVar6 = -0x80000000;
        if (dVar3 != 0.0) {
          iVar6 = -0x3f3 - (int)LZCOUNT(dVar3);
        }
        iVar1 = iVar2 + -0x3ff;
        if (iVar2 == 0) {
          iVar1 = iVar6;
        }
        if (uVar5 != 0x7ff) {
          iVar7 = iVar1;
        }
        if (-0x3ff < (int)(iVar7 + uVar4)) {
          auVar11._0_8_ = dVar18 + dVar15;
          auVar11._8_8_ = 0;
          auVar9 = FUN_1400081e8(auVar11,uVar4);
          return auVar9;
        }
        auVar12._0_8_ = dVar18 + dVar15;
        auVar12._8_8_ = 0;
        dVar3 = (dVar15 - (auVar12._0_8_ - dVar18)) +
                (dVar18 - (auVar12._0_8_ - (auVar12._0_8_ - dVar18)));
        if ((dVar3 != 0.0) &&
           ((((ulonglong)auVar12._0_8_ & 1) == 0) !=
            (((uint)((ulonglong)auVar12._0_8_ >> 0x34) & 0x7ff) + uVar4 != 0))) {
          auVar12._8_8_ = 0;
          auVar12._0_8_ =
               (double)((longlong)auVar12._0_8_ +
                        ((longlong)((ulonglong)dVar3 ^ (ulonglong)auVar12._0_8_) >> 0x3f) * 2 + 1);
        }
        auVar9 = FUN_1400081e8(auVar12,uVar4);
        return auVar9;
      }
      auVar10._8_8_ = 0;
      auVar10._0_8_ = dVar3;
      auVar9 = FUN_1400081e8(auVar10,uVar4);
      param_3 = dVar18 + auVar9._0_8_;
      goto LAB_14001271c;
    }
  }
  param_3 = dVar3 * param_2 + param_3;
LAB_14001271c:
  auVar8._8_8_ = 0;
  auVar8._0_8_ = param_3;
  return auVar8;
}

