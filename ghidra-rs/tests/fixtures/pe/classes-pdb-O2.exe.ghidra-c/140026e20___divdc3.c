
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined1 __cdecl
__divdc3(compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi *param_1,double param_2,
        double param_3,double param_4,double param_5)

{
  longlong lVar1;
  compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi cVar2;
  ulonglong uVar3;
  double *pdVar4;
  int iVar5;
  uint uVar6;
  int iVar7;
  double dVar8;
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  double dVar11;
  double dVar12;
  double dVar14;
  undefined1 auVar13 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  double local_a8;
  double local_a0 [16];
  
  dVar11 = ABS(param_4);
  dVar8 = ABS(param_5);
  dVar12 = dVar8;
  if (dVar8 <= dVar11) {
    dVar12 = dVar11;
  }
  uVar3 = ~-(ulonglong)NAN(dVar11) & (ulonglong)dVar12 | -(ulonglong)NAN(dVar11) & (ulonglong)dVar8;
  if (uVar3 >> 0x34 == 0x7ff) {
    uVar6 = (uint)(0x7ff0000000000000 < uVar3);
    iVar5 = uVar6 + 0x7fffffff;
joined_r0x000140026f0b:
    iVar7 = 0;
    if (1 < uVar6) {
      param_4 = ldexp__func_38(param_4,-iVar5);
      param_5 = ldexp__func_38(param_5,-iVar5);
      iVar7 = iVar5;
    }
  }
  else {
    uVar6 = (uint)(uVar3 >> 0x20);
    if (uVar6 >> 0x14 != 0) {
      uVar6 = uVar6 >> 0x14;
      iVar5 = uVar6 - 0x3ff;
      uVar6 = uVar6 + 0x7ffffc02;
      goto joined_r0x000140026f0b;
    }
    if (uVar3 != 0) {
      lVar1 = 0x3f;
      if (uVar3 != 0) {
        for (; uVar3 >> lVar1 == 0; lVar1 = lVar1 + -1) {
        }
      }
      iVar5 = (int)lVar1 + -0x432;
      uVar6 = (int)lVar1 + 0x7ffffbcf;
      goto joined_r0x000140026f0b;
    }
    iVar7 = 0;
    iVar5 = -0x80000000;
  }
  dVar12 = param_5 * param_5 + param_4 * param_4;
  iVar7 = -iVar7;
  dVar8 = ldexp__func_38((param_2 * param_4 + param_5 * param_3) / dVar12,iVar7);
  dVar11 = ldexp__func_38((param_3 * param_4 - param_2 * param_5) / dVar12,iVar7);
  pdVar4 = &local_a8;
  if ((NAN(dVar8)) && (NAN(dVar11))) {
    if (((dVar12 != 0.0) || (NAN(dVar12))) || ((NAN(param_2) && (NAN(param_3))))) {
      dVar12 = ABS(param_2);
      dVar14 = ABS(param_3);
      auVar19._0_4_ = -(uint)(SUB84(dVar12,0) == 0);
      auVar19._4_4_ = -(uint)((int)((ulonglong)dVar12 >> 0x20) == 0x7ff00000);
      auVar19._8_4_ = -(uint)(SUB84(dVar14,0) == 0);
      auVar19._12_4_ = -(uint)((int)((ulonglong)dVar14 >> 0x20) == 0x7ff00000);
      auVar15._4_4_ = auVar19._0_4_;
      auVar15._0_4_ = auVar19._4_4_;
      auVar15._8_4_ = auVar19._12_4_;
      auVar15._12_4_ = auVar19._8_4_;
      auVar15 = auVar15 & auVar19;
      iVar7 = movmskpd(iVar7,auVar15);
      if ((iVar7 == 0) ||
         ((0x7fefffffffffffff < (ulonglong)ABS(param_4) ||
          (0x7fefffffffffffff < (ulonglong)ABS(param_5))))) {
        if ((iVar5 == 0x7fffffff) &&
           (((ulonglong)dVar12 < 0x7ff0000000000000 && ((ulonglong)dVar14 < 0x7ff0000000000000)))) {
          auVar13._0_4_ = -(uint)(SUB84(ABS(param_5),0) == 0);
          auVar13._4_4_ = -(uint)((int)((ulonglong)ABS(param_5) >> 0x20) == 0x7ff00000);
          auVar13._8_4_ = -(uint)(SUB84(ABS(param_4),0) == 0);
          auVar13._12_4_ = -(uint)((int)((ulonglong)ABS(param_4) >> 0x20) == 0x7ff00000);
          auVar17._4_4_ = auVar13._0_4_;
          auVar17._0_4_ = auVar13._4_4_;
          auVar17._8_4_ = auVar13._12_4_;
          auVar17._12_4_ = auVar13._8_4_;
          auVar20._0_8_ = ((ulonglong)param_5 >> 0x20 & 0x80000000) << 0x20;
          auVar20._8_8_ = (ulonglong)param_4 & 0x8000000000000000;
          auVar20 = auVar20 | auVar17 & auVar13 & _DAT_140059710;
          dVar12 = auVar20._8_8_;
          auVar18._8_4_ = auVar20._0_4_;
          auVar18._0_8_ = dVar12;
          auVar18._12_4_ = auVar20._4_4_;
          dVar8 = (param_3 * auVar20._0_8_ + dVar12 * param_2) * 0.0;
          dVar11 = (param_3 * dVar12 - auVar18._8_8_ * param_2) * 0.0;
          pdVar4 = local_a0;
        }
        goto LAB_14002714c;
      }
      auVar16._0_8_ = auVar15._0_8_ & 0x3ff0000000000000;
      auVar16._8_8_ = auVar15._8_8_ & 0x3ff0000000000000;
      auVar9._0_8_ = (ulonglong)param_2 & 0x8000000000000000;
      auVar9._8_8_ = (ulonglong)param_3 & 0x8000000000000000;
      auVar9 = auVar9 | auVar16;
      dVar12 = auVar9._8_8_;
      auVar10._8_4_ = 0;
      auVar10._0_8_ = dVar12;
      auVar10._12_4_ = auVar9._4_4_;
      dVar8 = (param_4 * auVar9._0_8_ - param_5 * dVar12) * INFINITY;
      dVar11 = (param_4 * dVar12 - param_5 * auVar10._8_8_) * INFINITY;
    }
    else {
      dVar8 = (double)((ulonglong)param_4 & 0x8000000000000000 | 0x7ff0000000000000) * param_2;
      dVar11 = (double)((ulonglong)param_4 & 0x8000000000000000 | 0x7ff0000000000000) * param_3;
    }
    pdVar4 = local_a0;
  }
LAB_14002714c:
  *pdVar4 = dVar11;
  cVar2.imag._0_4_ = SUB84(dVar11,0);
  cVar2.real = dVar8;
  cVar2.imag._4_4_ = (int)((ulonglong)dVar11 >> 0x20);
  *param_1 = cVar2;
  return (char)param_1;
}

