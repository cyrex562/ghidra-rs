
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined1 __cdecl
__divdc3(compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi *param_1,double param_2,
        double param_3,double param_4,double param_5)

{
  uint uVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  double *pdVar4;
  undefined4 extraout_EDX;
  int iVar5;
  uint uVar6;
  int iVar7;
  double dVar8;
  double dVar9;
  double dVar10;
  undefined1 auVar11 [16];
  double dVar12;
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  ulonglong uVar15;
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined8 uVar20;
  undefined8 uVar21;
  undefined4 in_stack_00000008;
  undefined1 in_stack_ffffff70 [16];
  undefined1 auVar22 [16];
  uint local_80;
  uint uStack_7c;
  double local_78;
  double local_70;
  undefined8 uStack_68;
  uint uStack_5c;
  uint uStack_54;
  double local_50;
  double dStack_48;
  double local_40;
  double dStack_38;
  double local_30;
  double dStack_28;
  double local_20 [2];
  
  dStack_38 = (double)CONCAT44(param_4._0_4_,param_3._4_4_);
  uVar20 = 0;
  dVar10 = (double)CONCAT44(param_5._0_4_,param_4._4_4_);
  uVar21 = 0;
  dVar12 = ABS(dStack_38);
  dVar8 = ABS(dVar10);
  dVar9 = dVar8;
  if (dVar8 <= dVar12) {
    dVar9 = dVar12;
  }
  uVar15 = ~-(ulonglong)NAN(dVar12) & (ulonglong)dVar9 | -(ulonglong)NAN(dVar12) & (ulonglong)dVar8;
  uStack_7c = (uint)(uVar15 >> 0x20);
  local_80 = (uint)uVar15;
  uVar6 = uStack_7c >> 0x14;
  if (uVar6 == 0x7ff) {
    uVar6 = (uint)(0x7ff00000 < uStack_7c || 0x7ff00000 - uStack_7c < (uint)(local_80 != 0));
    iVar7 = uVar6 + 0x7fffffff;
  }
  else if (uVar6 == 0) {
    if (local_80 == 0 && uStack_7c == 0) {
      iVar7 = -0x80000000;
      goto LAB_00422467;
    }
    uVar6 = 0x1f;
    if (local_80 != 0) {
      for (; local_80 >> uVar6 == 0; uVar6 = uVar6 - 1) {
      }
    }
    uVar1 = 0x1f;
    if (uStack_7c != 0) {
      for (; uStack_7c >> uVar1 == 0; uVar1 = uVar1 - 1) {
      }
    }
    uVar6 = uVar6 ^ 0x1f | 0x20;
    if (uStack_7c != 0) {
      uVar6 = uVar1 ^ 0x1f;
    }
    iVar7 = -uVar6 + -0x3f3;
    uVar6 = -uVar6 + 0x7ffffc0e;
  }
  else {
    iVar7 = uVar6 - 0x3ff;
    uVar6 = uVar6 + 0x7ffffc02;
  }
  if (1 < uVar6) {
    auVar13._8_8_ = 0;
    auVar13._0_8_ = dStack_38;
    ldexp__func_38(in_stack_ffffff70._0_8_,in_stack_ffffff70._8_4_);
    dVar10 = (double)CONCAT44(param_5._0_4_,param_4._4_4_);
    uVar21 = 0;
    ldexp__func_38(auVar13._0_8_,auVar13._8_4_);
    dStack_38 = auVar13._0_8_;
    uVar20 = auVar13._8_8_;
  }
LAB_00422467:
  auVar22._8_8_ = uVar20;
  auVar22._0_8_ = dStack_38;
  local_50 = dVar10 * dVar10 + dStack_38 * dStack_38;
  dVar8 = (double)CONCAT44(param_2._0_4_,in_stack_00000008) * dStack_38 +
          dVar10 * (double)CONCAT44(param_3._0_4_,param_2._4_4_);
  dVar9 = dVar8 / local_50;
  local_70 = dVar10;
  uStack_68 = uVar21;
  dStack_48 = dVar8;
  local_40 = dVar10;
  ldexp__func_38(dStack_38,(int)uVar20);
  dVar10 = ((double)CONCAT44(param_3._0_4_,param_2._4_4_) * auVar22._0_8_ -
           (double)CONCAT44(param_2._0_4_,in_stack_00000008) * local_70) / local_50;
  local_30 = dVar9;
  dStack_28 = dVar8;
  ldexp__func_38(auVar22._0_8_,auVar22._8_4_);
  pdVar4 = local_20;
  if ((NAN(local_30)) && (NAN(dVar10))) {
    dVar9 = auVar22._0_8_;
    if (((local_50 != 0.0) || (NAN(local_50))) ||
       ((NAN((double)CONCAT44(param_2._0_4_,in_stack_00000008)) &&
        (NAN((double)CONCAT44(param_3._0_4_,param_2._4_4_)))))) {
      auVar2._4_4_ = param_2._0_4_;
      auVar2._0_4_ = in_stack_00000008;
      auVar2._8_4_ = param_2._4_4_;
      auVar2._12_4_ = param_3._0_4_;
      auVar13 = _DAT_00438980 & auVar2;
      auVar19._0_4_ = -(uint)(auVar13._0_4_ == 0);
      auVar19._4_4_ = -(uint)(auVar13._4_4_ == 0x7ff00000);
      auVar19._8_4_ = -(uint)(auVar13._8_4_ == 0);
      auVar19._12_4_ = -(uint)(auVar13._12_4_ == 0x7ff00000);
      auVar16._4_4_ = auVar19._0_4_;
      auVar16._0_4_ = auVar19._4_4_;
      auVar16._8_4_ = auVar19._12_4_;
      auVar16._12_4_ = auVar19._8_4_;
      iVar5 = movmskpd(extraout_EDX,auVar16 & auVar19);
      if ((iVar5 == 0) ||
         ((uStack_54 = auVar22._4_4_, 0x7fefffff < (uStack_54 & 0x7fffffff) ||
          (uStack_5c = (uint)((ulonglong)local_70 >> 0x20), 0x7fefffff < (uStack_5c & 0x7fffffff))))
         ) {
        if ((iVar7 == 0x7fffffff) && ((auVar13._4_4_ < 0x7ff00000 && (auVar13._12_4_ < 0x7ff00000)))
           ) {
          auVar3._8_8_ = dStack_38;
          auVar3._0_8_ = local_40;
          pdVar4 = &local_78;
          auVar13 = _DAT_00438980 & auVar3;
          auVar14._0_4_ = -(uint)(auVar13._0_4_ == 0);
          auVar14._4_4_ = -(uint)(auVar13._4_4_ == 0x7ff00000);
          auVar14._8_4_ = -(uint)(auVar13._8_4_ == 0);
          auVar14._12_4_ = -(uint)(auVar13._12_4_ == 0x7ff00000);
          auVar17._4_4_ = auVar14._0_4_;
          auVar17._0_4_ = auVar14._4_4_;
          auVar17._8_4_ = auVar14._12_4_;
          auVar17._12_4_ = auVar14._8_4_;
          auVar13 = auVar3 & _DAT_00438990 | auVar17 & auVar14 & _DAT_004389b0;
          auVar18._0_8_ = auVar13._8_8_;
          auVar18._8_4_ = auVar13._0_4_;
          auVar18._12_4_ = auVar13._4_4_;
          local_30 = ((double)CONCAT44(param_3._0_4_,param_2._4_4_) * auVar13._0_8_ +
                     auVar18._0_8_ * (double)CONCAT44(param_2._0_4_,in_stack_00000008)) * 0.0;
          dVar10 = ((double)CONCAT44(param_3._0_4_,param_2._4_4_) * auVar18._0_8_ -
                   auVar18._8_8_ * (double)CONCAT44(param_2._0_4_,in_stack_00000008)) * 0.0;
        }
      }
      else {
        pdVar4 = &local_78;
        auVar13 = auVar2 & _DAT_00438990 | auVar16 & auVar19 & _DAT_004389b0;
        dVar8 = auVar13._8_8_;
        auVar11._8_4_ = auVar13._0_4_;
        auVar11._0_8_ = dVar8;
        auVar11._12_4_ = auVar13._4_4_;
        dVar10 = (dVar9 * dVar8 - local_70 * auVar11._8_8_) * INFINITY;
        local_30 = (dVar9 * auVar13._0_8_ - local_70 * dVar8) * INFINITY;
      }
    }
    else {
      pdVar4 = &local_78;
      local_30 = (double)((ulonglong)dVar9 & 0x8000000000000000 | 0x7ff0000000000000) *
                 (double)CONCAT44(param_2._0_4_,in_stack_00000008);
      dVar10 = (double)((ulonglong)dVar9 & 0x8000000000000000 | 0x7ff0000000000000) *
               (double)CONCAT44(param_3._0_4_,param_2._4_4_);
    }
  }
  *pdVar4 = dVar10;
  param_1->real = local_30;
  param_1->imag = dVar10;
  return (char)param_1;
}

