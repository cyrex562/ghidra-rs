
undefined1 __cdecl
__muldc3(compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi *param_1,double param_2,
        double param_3,double param_4,double param_5)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  double dVar3;
  double dVar4;
  double *pdVar5;
  uint uVar6;
  undefined4 uVar7;
  int iVar8;
  ulonglong uVar9;
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  double dVar12;
  ulonglong uVar13;
  undefined1 auVar14 [16];
  double dVar15;
  double dVar16;
  double dVar17;
  double dVar18;
  int in_stack_00000008;
  undefined8 local_80;
  int local_68;
  uint uStack_64;
  int local_60;
  uint uStack_5c;
  undefined8 local_40;
  undefined1 local_30 [16];
  double local_20;
  double local_18;
  
  pdVar5 = &local_18;
  dVar3 = (double)CONCAT44(param_2._0_4_,in_stack_00000008) *
          (double)CONCAT44(param_4._0_4_,param_3._4_4_);
  dVar4 = (double)CONCAT44(param_3._0_4_,param_2._4_4_) *
          (double)CONCAT44(param_5._0_4_,param_4._4_4_);
  dVar17 = (double)CONCAT44(param_3._0_4_,param_2._4_4_) *
           (double)CONCAT44(param_4._0_4_,param_3._4_4_);
  dVar18 = (double)CONCAT44(param_2._0_4_,in_stack_00000008) *
           (double)CONCAT44(param_5._0_4_,param_4._4_4_);
  dVar15 = dVar3 - dVar4;
  dVar16 = dVar18 + dVar17;
  if ((NAN(dVar15)) && (NAN(dVar16))) {
    local_30._4_4_ = param_2._0_4_;
    local_30._0_4_ = in_stack_00000008;
    local_30._8_8_ = 0;
    dVar12 = (double)CONCAT44(param_4._0_4_,param_3._4_4_);
    uVar9 = 0x3ff0000000000000;
    local_80 = (double)CONCAT44(param_5._0_4_,param_4._4_4_);
    if (((param_2._0_4_ & 0x7fffffff) == 0x7ff00000 && in_stack_00000008 == 0) ||
       (uVar9 = 0, (param_3._0_4_ & 0x7fffffff) == 0x7ff00000 && param_2._4_4_ == 0)) {
      local_30._8_8_ = 0;
      local_30._0_8_ = uVar9 | ((ulonglong)param_2 & 0x80000000) << 0x20;
      uVar9 = 0x3ff0000000000000;
      uVar6 = param_3._0_4_ & 0x7fffffff ^ 0x7ff00000 | param_2._4_4_;
      if (uVar6 != 0) {
        uVar9 = 0;
      }
      uVar7 = CONCAT31((int3)(uVar6 >> 8),1);
      local_40 = (double)(((ulonglong)param_3 & 0x80000000) << 0x20 | uVar9);
      uVar9 = -(ulonglong)NAN((double)CONCAT44(param_4._0_4_,param_3._4_4_));
      dVar12 = (double)(~uVar9 & CONCAT44(param_4._0_4_,param_3._4_4_) |
                       ((ulonglong)param_4 & 0x80000000) << 0x20 & uVar9);
      if (NAN((double)CONCAT44(param_5._0_4_,param_4._4_4_))) {
        local_80 = (double)(((ulonglong)param_5 & 0x80000000) << 0x20);
      }
    }
    else {
      local_40 = (double)CONCAT44(param_3._0_4_,param_2._4_4_);
      uVar7 = 0;
    }
    uVar13 = 0x3ff0000000000000;
    uStack_5c = (uint)((ulonglong)dVar12 >> 0x20);
    local_60 = SUB84(dVar12,0);
    local_68 = SUB84(local_80,0);
    uStack_64 = (uint)((ulonglong)local_80 >> 0x20);
    uVar9 = uVar13;
    if (((uStack_5c & 0x7fffffff) == 0x7ff00000 && local_60 == 0) ||
       (uVar9 = 0, (uStack_64 & 0x7fffffff) == 0x7ff00000 && local_68 == 0)) {
      dVar12 = (double)(uVar9 | (ulonglong)dVar12 & 0x8000000000000000);
      if ((uStack_64 & 0x7fffffff) != 0x7ff00000 || local_68 != 0) {
        uVar13 = 0;
      }
      local_80 = (double)((ulonglong)local_80 & 0x8000000000000000 | uVar13);
      auVar10._0_8_ = ~-(ulonglong)NAN((double)local_30._0_8_) & local_30._0_8_;
      auVar10._8_8_ = 0;
      auVar1._8_8_ = local_30._8_8_ & 0x8000000000000000 & local_30._8_8_;
      auVar1._0_8_ = local_30._0_8_ & 0x8000000000000000 & -(ulonglong)NAN((double)local_30._0_8_);
      local_30._0_4_ = SUB164(auVar10 | auVar1,0);
      local_30._4_4_ = SUB164(auVar10 | auVar1,4);
      if (NAN(local_40)) {
        local_40 = (double)((ulonglong)local_40 & 0x8000000000000000);
      }
    }
    else if ((char)uVar7 == '\0') {
      auVar2._4_4_ = -(uint)(ABS(dVar4) == INFINITY);
      auVar2._0_4_ = -(uint)(ABS(dVar3) == INFINITY);
      auVar2._8_4_ = -(uint)(ABS(dVar17) == INFINITY);
      auVar2._12_4_ = -(uint)(ABS(dVar18) == INFINITY);
      iVar8 = movmskps(uVar7,auVar2);
      if (iVar8 == 0) goto LAB_004247b6;
      auVar11._0_8_ = local_30._0_8_ & 0x8000000000000000 & -(ulonglong)NAN((double)local_30._0_8_);
      auVar11._8_8_ = local_30._8_8_ & 0x8000000000000000 & local_30._8_8_;
      auVar14._0_8_ = ~-(ulonglong)NAN((double)local_30._0_8_) & local_30._0_8_;
      auVar14._8_8_ = 0;
      local_30._0_4_ = SUB164(auVar14 | auVar11,0);
      local_30._4_4_ = SUB164(auVar14 | auVar11,4);
      local_40 = (double)(~-(ulonglong)NAN(local_40) & (ulonglong)local_40 |
                         (ulonglong)local_40 & 0x8000000000000000 & -(ulonglong)NAN(local_40));
      dVar12 = (double)(~-(ulonglong)NAN(dVar12) & (ulonglong)dVar12 |
                       (ulonglong)dVar12 & 0x8000000000000000 & -(ulonglong)NAN(dVar12));
      if (NAN(local_80)) {
        local_80 = (double)((ulonglong)local_80 & 0x8000000000000000);
      }
    }
    else {
    }
    pdVar5 = &local_20;
    dVar15 = ((double)CONCAT44(local_30._4_4_,local_30._0_4_) * dVar12 - local_40 * local_80) *
             INFINITY;
    dVar16 = (local_40 * dVar12 + (double)CONCAT44(local_30._4_4_,local_30._0_4_) * local_80) *
             INFINITY;
  }
LAB_004247b6:
  param_1->real = dVar15;
  *pdVar5 = dVar16;
  param_1->imag = dVar16;
  return (char)param_1;
}

