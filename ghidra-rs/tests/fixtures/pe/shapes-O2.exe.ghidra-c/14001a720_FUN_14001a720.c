
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined1 (*) [16]
FUN_14001a720(undefined1 (*param_1) [16],double param_2,double param_3,double param_4,double param_5
             )

{
  longlong lVar1;
  undefined1 auVar2 [16];
  ulonglong uVar3;
  double *pdVar4;
  undefined1 (*pauVar5) [16];
  int iVar6;
  int iVar7;
  uint uVar8;
  double dVar9;
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  double dVar12;
  double dVar13;
  double dVar15;
  undefined1 auVar14 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  double local_a8;
  double local_a0 [16];
  
  dVar12 = ABS(param_4);
  dVar9 = ABS(param_5);
  dVar13 = dVar9;
  if (dVar9 <= dVar12) {
    dVar13 = dVar12;
  }
  uVar3 = ~-(ulonglong)NAN(dVar12) & (ulonglong)dVar13 | -(ulonglong)NAN(dVar12) & (ulonglong)dVar9;
  if (uVar3 >> 0x34 == 0x7ff) {
    uVar8 = (uint)(0x7ff0000000000000 < uVar3);
    iVar7 = uVar8 + 0x7fffffff;
    pauVar5 = (undefined1 (*) [16])0x7ff0000000000000;
joined_r0x00014001a80b:
    iVar6 = 0;
    if (1 < uVar8) {
      param_4 = FUN_14000a660(pauVar5,(ulonglong)(uint)-iVar7);
      param_5 = FUN_14000a660(pauVar5,(ulonglong)(uint)-iVar7);
      iVar6 = iVar7;
    }
  }
  else {
    uVar8 = (uint)(uVar3 >> 0x20);
    pauVar5 = param_1;
    if (uVar8 >> 0x14 != 0) {
      uVar8 = uVar8 >> 0x14;
      iVar7 = uVar8 - 0x3ff;
      uVar8 = uVar8 + 0x7ffffc02;
      goto joined_r0x00014001a80b;
    }
    if (uVar3 != 0) {
      lVar1 = 0x3f;
      if (uVar3 != 0) {
        for (; uVar3 >> lVar1 == 0; lVar1 = lVar1 + -1) {
        }
      }
      iVar7 = (int)lVar1 + -0x432;
      uVar8 = (int)lVar1 + 0x7ffffbcf;
      goto joined_r0x00014001a80b;
    }
    iVar6 = 0;
    iVar7 = -0x80000000;
  }
  dVar13 = param_5 * param_5 + param_4 * param_4;
  uVar8 = -iVar6;
  dVar9 = FUN_14000a660(pauVar5,(ulonglong)uVar8);
  dVar12 = FUN_14000a660(pauVar5,(ulonglong)uVar8);
  pdVar4 = &local_a8;
  if ((NAN(dVar9)) && (NAN(dVar12))) {
    if (((dVar13 != 0.0) || (NAN(dVar13))) || ((NAN(param_2) && (NAN(param_3))))) {
      dVar13 = ABS(param_2);
      dVar15 = ABS(param_3);
      auVar20._0_4_ = -(uint)(SUB84(dVar13,0) == 0);
      auVar20._4_4_ = -(uint)((int)((ulonglong)dVar13 >> 0x20) == 0x7ff00000);
      auVar20._8_4_ = -(uint)(SUB84(dVar15,0) == 0);
      auVar20._12_4_ = -(uint)((int)((ulonglong)dVar15 >> 0x20) == 0x7ff00000);
      auVar16._4_4_ = auVar20._0_4_;
      auVar16._0_4_ = auVar20._4_4_;
      auVar16._8_4_ = auVar20._12_4_;
      auVar16._12_4_ = auVar20._8_4_;
      auVar16 = auVar16 & auVar20;
      iVar6 = movmskpd(uVar8,auVar16);
      if ((iVar6 == 0) ||
         ((0x7fefffffffffffff < (ulonglong)ABS(param_4) ||
          (0x7fefffffffffffff < (ulonglong)ABS(param_5))))) {
        if ((iVar7 == 0x7fffffff) &&
           (((ulonglong)dVar13 < 0x7ff0000000000000 && ((ulonglong)dVar15 < 0x7ff0000000000000)))) {
          auVar14._0_4_ = -(uint)(SUB84(ABS(param_5),0) == 0);
          auVar14._4_4_ = -(uint)((int)((ulonglong)ABS(param_5) >> 0x20) == 0x7ff00000);
          auVar14._8_4_ = -(uint)(SUB84(ABS(param_4),0) == 0);
          auVar14._12_4_ = -(uint)((int)((ulonglong)ABS(param_4) >> 0x20) == 0x7ff00000);
          auVar18._4_4_ = auVar14._0_4_;
          auVar18._0_4_ = auVar14._4_4_;
          auVar18._8_4_ = auVar14._12_4_;
          auVar18._12_4_ = auVar14._8_4_;
          auVar21._0_8_ = ((ulonglong)param_5 >> 0x20 & 0x80000000) << 0x20;
          auVar21._8_8_ = (ulonglong)param_4 & 0x8000000000000000;
          auVar21 = auVar21 | auVar18 & auVar14 & _DAT_14002c990;
          dVar13 = auVar21._8_8_;
          auVar19._8_4_ = auVar21._0_4_;
          auVar19._0_8_ = dVar13;
          auVar19._12_4_ = auVar21._4_4_;
          dVar9 = (param_3 * auVar21._0_8_ + dVar13 * param_2) * 0.0;
          dVar12 = (param_3 * dVar13 - auVar19._8_8_ * param_2) * 0.0;
          pdVar4 = local_a0;
        }
        goto LAB_14001aa4c;
      }
      auVar17._0_8_ = auVar16._0_8_ & 0x3ff0000000000000;
      auVar17._8_8_ = auVar16._8_8_ & 0x3ff0000000000000;
      auVar10._0_8_ = (ulonglong)param_2 & 0x8000000000000000;
      auVar10._8_8_ = (ulonglong)param_3 & 0x8000000000000000;
      auVar10 = auVar10 | auVar17;
      dVar13 = auVar10._8_8_;
      auVar11._8_4_ = 0;
      auVar11._0_8_ = dVar13;
      auVar11._12_4_ = auVar10._4_4_;
      dVar9 = (param_4 * auVar10._0_8_ - param_5 * dVar13) * INFINITY;
      dVar12 = (param_4 * dVar13 - param_5 * auVar11._8_8_) * INFINITY;
    }
    else {
      dVar9 = (double)((ulonglong)param_4 & 0x8000000000000000 | 0x7ff0000000000000) * param_2;
      dVar12 = (double)((ulonglong)param_4 & 0x8000000000000000 | 0x7ff0000000000000) * param_3;
    }
    pdVar4 = local_a0;
  }
LAB_14001aa4c:
  *pdVar4 = dVar12;
  auVar2._8_4_ = SUB84(dVar12,0);
  auVar2._0_8_ = dVar9;
  auVar2._12_4_ = (int)((ulonglong)dVar12 >> 0x20);
  *param_1 = auVar2;
  return param_1;
}

