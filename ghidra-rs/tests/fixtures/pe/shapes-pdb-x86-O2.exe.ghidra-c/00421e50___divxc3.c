
undefined1 __cdecl
__divxc3(compiler_rt_complexAbi_f80_compiler_rt_hardFloatAbi_f80___Abi *param_1,float10 param_2,
        float10 param_3,float10 param_4,float10 param_5)

{
  uint uVar1;
  float10 fVar2;
  uint uVar3;
  float10 *pfVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  bool bVar9;
  unkbyte10 extraout_ST0;
  float10 extraout_ST0_00;
  float10 extraout_ST0_01;
  float10 extraout_ST0_02;
  float10 extraout_ST0_03;
  float10 fVar10;
  float10 fVar11;
  float10 fVar12;
  float10 fVar13;
  float10 fVar14;
  int in_stack_00000008;
  undefined6 in_stack_00000016;
  undefined4 in_stack_00000026;
  undefined2 in_stack_fffffeaa;
  undefined6 uVar15;
  int in_stack_fffffeb8;
  undefined6 in_stack_fffffebc;
  int local_f0;
  int local_e0;
  int local_d0;
  uint uStack_cc;
  uint uStack_bc;
  ushort uStack_b8;
  uint local_b0;
  uint uStack_ac;
  ushort uStack_a8;
  uint uStack_8c;
  ushort uStack_88;
  uint uStack_7c;
  ushort uStack_78;
  float10 local_74;
  float10 local_68;
  byte bStack_3b;
  byte bStack_2f;
  float10 local_20;
  
  fVar12 = (float10)CONCAT46(in_stack_00000026,param_3._4_6_);
  fVar2 = (float10)CONCAT28(param_3._0_2_,CONCAT62(in_stack_00000016,param_2._8_2_));
  fVar10 = (float10)CONCAT64(param_2._0_6_,in_stack_00000008);
  uVar15 = SUB106(ABS(param_4),0);
  __fmaxx(SUB104(ABS(fVar12),0),
          (float10)CONCAT64(uVar15,CONCAT22(in_stack_fffffeaa,
                                            (short)((unkuint10)ABS(fVar12) >> 0x40))),
          (float10)CONCAT64(in_stack_fffffebc,in_stack_fffffeb8));
  uStack_a8 = (ushort)((unkuint10)extraout_ST0 >> 0x40);
  uVar3 = (uint)uStack_a8;
  local_b0 = (uint)extraout_ST0;
  uStack_ac = (uint)((unkuint10)extraout_ST0 >> 0x20);
  if (uVar3 == 0x7fff) {
    iVar8 = (0x80000000 < uStack_ac || 0x80000000 - uStack_ac < (uint)(local_b0 != 0)) + 0x7fffffff;
LAB_00421f4c:
    uVar3 = iVar8 + 0x80000001;
joined_r0x00421f5f:
    if (1 < uVar3) {
      ldexp__func_37((float10 *)((unkuint10)param_3 >> 0x20),
                     (float10)CONCAT64(uVar15,CONCAT22(in_stack_fffffeaa,
                                                       (short)((uint)in_stack_00000026 >> 0x10))),
                     in_stack_fffffeb8);
      ldexp__func_37(SUB104(param_4,0),
                     (float10)CONCAT64(uVar15,CONCAT22(in_stack_fffffeaa,
                                                       (short)((unkuint10)param_4 >> 0x40))),
                     in_stack_fffffeb8);
      param_4 = extraout_ST0_01;
      fVar12 = extraout_ST0_00;
    }
  }
  else {
    if (uVar3 != 0) {
      iVar8 = uVar3 - 0x3fff;
      goto LAB_00421f4c;
    }
    if (local_b0 != 0 || uStack_ac != 0) {
      uVar1 = uStack_ac >> 0x10;
      uVar5 = uStack_ac << 0x10 | local_b0 >> 0x10;
      uVar3 = 0x1f;
      if (uVar5 != 0) {
        for (; uVar5 >> uVar3 == 0; uVar3 = uVar3 - 1) {
        }
      }
      uVar7 = 0x1f;
      if (uVar1 != 0) {
        for (; uVar1 >> uVar7 == 0; uVar7 = uVar7 - 1) {
        }
      }
      uVar3 = uVar3 ^ 0x1f | 0x20;
      if (uVar1 != 0) {
        uVar3 = uVar7 ^ 0x1f;
      }
      local_b0 = local_b0 << 0x10;
      uVar7 = 0x1f;
      if (local_b0 != 0) {
        for (; local_b0 >> uVar7 == 0; uVar7 = uVar7 - 1) {
        }
      }
      uVar6 = 0x40;
      if (local_b0 != 0) {
        uVar6 = uVar7 ^ 0x1f;
      }
      uVar7 = uVar6 + 0x40;
      if (uVar5 != 0 || uVar1 != 0) {
        uVar7 = uVar3;
      }
      iVar8 = -uVar7 + -0x3fee;
      uVar3 = -uVar7 + 0x7fffc013;
      goto joined_r0x00421f5f;
    }
    iVar8 = -0x80000000;
  }
  fVar13 = param_4 * param_4 + fVar12 * fVar12;
  fVar14 = (fVar2 * param_4 + fVar10 * fVar12) / fVar13;
  ldexp__func_37(SUB104(fVar14,0),
                 (float10)CONCAT64(uVar15,CONCAT22(in_stack_fffffeaa,
                                                   (short)((unkuint10)fVar14 >> 0x40))),
                 in_stack_fffffeb8);
  fVar14 = (fVar2 * fVar12 - fVar10 * param_4) / fVar13;
  local_68 = extraout_ST0_02;
  ldexp__func_37(SUB104(fVar14,0),
                 (float10)CONCAT64(uVar15,CONCAT22(in_stack_fffffeaa,
                                                   (short)((unkuint10)fVar14 >> 0x40))),
                 in_stack_fffffeb8);
  pfVar4 = &local_20;
  fVar14 = extraout_ST0_03;
  if (NAN(local_68)) {
    if (NAN(extraout_ST0_03)) {
      fVar11 = (float10)0;
      bStack_3b = (byte)((unkuint10)fVar12 >> 0x48);
      if (((fVar13 == fVar11) && (!NAN(fVar13) && !NAN(fVar11))) && (!NAN(fVar2) || !NAN(fVar10))) {
        pfVar4 = &local_74;
        fVar14 = (float10)INFINITY;
        if ((bStack_3b & 0x80) != 0) {
          fVar14 = (float10)-INFINITY;
        }
        local_68 = fVar10 * fVar14;
        fVar14 = fVar14 * fVar2;
        goto LAB_0042231e;
      }
      uStack_b8 = (ushort)((unkuint10)param_2 >> 0x20);
      uStack_bc = SUB104(param_2,0);
      uVar3 = uStack_b8 & 0x7fff;
      uStack_78 = (ushort)((unkuint10)fVar12 >> 0x40);
      uStack_7c = (uint)((unkuint10)fVar12 >> 0x20);
      uStack_88 = (ushort)((unkuint10)param_4 >> 0x40);
      uStack_8c = (uint)((unkuint10)param_4 >> 0x20);
      local_d0 = (int)CONCAT62(in_stack_00000016,param_2._8_2_);
      uStack_cc = (uint)((uint6)in_stack_00000016 >> 0x10);
      if (((!(uStack_bc == 0x80000000 && (uVar3 == 0x7fff && in_stack_00000008 == 0))) &&
          (!(uStack_cc == 0x80000000 && ((param_3._0_2_ & 0x7fff) == 0x7fff && local_d0 == 0)))) ||
         ((!((uStack_78 & 0x7fff) < 0x7fff ||
            (uStack_78 & 0x7fff) - 0x7fff < (uint)(uStack_7c < 0x80000000)) ||
          (!((uStack_88 & 0x7fff) < 0x7fff ||
            (uStack_88 & 0x7fff) - 0x7fff < (uint)(uStack_8c < 0x80000000)))))) {
        bVar9 = false;
        if (iVar8 == 0x7fffffff) {
          bVar9 = uVar3 < 0x7fff || uVar3 - 0x7fff < (uint)(uStack_bc < 0x80000000);
        }
        if (bVar9) {
          fVar13 = local_68;
          if (0x7ffe < (param_3._0_2_ & 0x7fff) &&
              (uint)(uStack_cc < 0x80000000) <= (param_3._0_2_ & 0x7fff) - 0x7fff)
          goto LAB_00422341;
          local_e0 = SUB104(fVar12,0);
          fVar12 = fVar11;
          if (uStack_7c == 0x80000000 && ((uStack_78 & 0x7fff) == 0x7fff && local_e0 == 0)) {
            fVar12 = (float10)1;
          }
          if ((bStack_3b & 0x80) != 0) {
            fVar12 = -fVar12;
          }
          local_f0 = SUB104(param_4,0);
          pfVar4 = &local_74;
          fVar14 = fVar11;
          if (uStack_8c == 0x80000000 && ((uStack_88 & 0x7fff) == 0x7fff && local_f0 == 0)) {
            fVar14 = (float10)1;
          }
          bStack_2f = (byte)((unkuint10)param_4 >> 0x48);
          if ((bStack_2f & 0x80) != 0) {
            fVar14 = -fVar14;
          }
          local_68 = (fVar2 * fVar14 + fVar10 * fVar12) * fVar11;
          fVar14 = fVar11 * (fVar2 * fVar12 - fVar10 * fVar14);
        }
      }
      else {
        fVar10 = fVar11;
        if (uStack_bc == 0x80000000 && (uVar3 == 0x7fff && in_stack_00000008 == 0)) {
          fVar10 = (float10)1;
        }
        if ((param_2._0_6_ & 0x800000000000) != 0) {
          fVar10 = -fVar10;
        }
        if (uStack_cc == 0x80000000 && ((param_3._0_2_ & 0x7fff) == 0x7fff && local_d0 == 0)) {
          fVar11 = (float10)1;
        }
        if ((param_3._0_2_ & 0x8000) != 0) {
          fVar11 = -fVar11;
        }
        local_68 = (fVar10 * fVar12 - fVar11 * param_4) * (float10)INFINITY;
        fVar14 = (fVar11 * fVar12 - fVar10 * param_4) * (float10)INFINITY;
        pfVar4 = &local_74;
      }
    }
    fVar13 = local_68;
  }
  else {
LAB_0042231e:
    fVar13 = local_68;
  }
LAB_00422341:
  *pfVar4 = fVar14;
  param_1->real = fVar13;
  param_1->imag = fVar14;
  return (char)param_1;
}

