
undefined1 __cdecl
__mulxc3(compiler_rt_complexAbi_f80_compiler_rt_hardFloatAbi_f80___Abi *param_1,float10 param_2,
        float10 param_3,float10 param_4,float10 param_5)

{
  bool bVar1;
  float10 *pfVar2;
  float10 fVar3;
  float10 fVar4;
  float10 fVar5;
  float10 fVar6;
  float10 fVar7;
  float10 fVar8;
  float10 fVar9;
  float10 fVar10;
  float10 fVar11;
  float10 fVar12;
  float10 fVar13;
  int in_stack_00000008;
  undefined6 in_stack_00000016;
  uint in_stack_00000026;
  int local_180;
  int iStack_17c;
  ushort uStack_178;
  int local_170;
  int iStack_16c;
  ushort uStack_168;
  int local_160;
  int iStack_15c;
  ushort uStack_158;
  int local_150;
  int iStack_14c;
  ushort uStack_148;
  int local_140;
  int iStack_13c;
  ushort uStack_138;
  int local_130;
  int iStack_12c;
  ushort uStack_128;
  int local_120;
  int iStack_11c;
  int iStack_10c;
  ushort uStack_108;
  byte bStack_b3;
  byte bStack_a7;
  byte bStack_9b;
  byte bStack_8f;
  byte bStack_53;
  float10 local_2c;
  float10 local_20;
  
  fVar9 = (float10)CONCAT46(in_stack_00000026,param_3._4_6_);
  fVar10 = (float10)CONCAT28(param_3._0_2_,CONCAT62(in_stack_00000016,param_2._8_2_));
  fVar8 = (float10)CONCAT64(param_2._0_6_,in_stack_00000008);
  fVar3 = fVar8 * fVar9;
  fVar4 = fVar10 * param_4;
  fVar11 = fVar3 - fVar4;
  fVar5 = fVar8 * param_4;
  fVar6 = fVar10 * fVar9;
  fVar12 = fVar5 + fVar6;
  pfVar2 = &local_20;
  if (!(NAN(fVar12) && NAN(fVar11))) goto LAB_0042432e;
  uStack_108 = (ushort)((unkuint10)param_2 >> 0x20);
  iStack_10c = SUB104(param_2,0);
  local_120 = (int)CONCAT62(in_stack_00000016,param_2._8_2_);
  iStack_11c = (int)((uint6)in_stack_00000016 >> 0x10);
  if (((uStack_108 & 0x7fff) == 0x7fff && in_stack_00000008 == 0) && iStack_10c == -0x80000000) {
    fVar13 = (float10)1;
    fVar7 = (float10)0;
    if ((local_120 == 0 && (param_3._0_2_ & 0x7fff) == 0x7fff) && iStack_11c == -0x80000000) {
      fVar7 = fVar13;
    }
LAB_004241aa:
    fVar8 = ABS(fVar13);
    if ((param_2._0_6_ & 0x800000000000) != 0) {
      fVar8 = -ABS(fVar13);
    }
    fVar10 = ABS(fVar7);
    if ((param_3._0_2_ & 0x8000) != 0) {
      fVar10 = -ABS(fVar7);
    }
    if (NAN(fVar9)) {
      fVar9 = (float10)0;
      if ((in_stack_00000026 & 0x80000000) != 0) {
        fVar9 = -(float10)0;
      }
    }
    bVar1 = true;
    if (NAN(param_4)) {
      bStack_53 = (byte)((unkuint10)param_4 >> 0x48);
      param_4 = (float10)0;
      if ((bStack_53 & 0x80) != 0) {
        param_4 = -(float10)0;
      }
    }
  }
  else {
    fVar13 = (float10)0;
    fVar7 = (float10)1;
    if ((local_120 == 0 && (param_3._0_2_ & 0x7fff) == 0x7fff) && iStack_11c == -0x80000000)
    goto LAB_004241aa;
    bVar1 = false;
  }
  uStack_128 = (ushort)((unkuint10)fVar9 >> 0x40);
  iStack_12c = (int)((unkuint10)fVar9 >> 0x20);
  local_130 = SUB104(fVar9,0);
  uStack_138 = (ushort)((unkuint10)param_4 >> 0x40);
  local_140 = SUB104(param_4,0);
  iStack_13c = (int)((unkuint10)param_4 >> 0x20);
  bStack_a7 = (byte)((unkuint10)fVar8 >> 0x48);
  bStack_b3 = (byte)((unkuint10)fVar10 >> 0x48);
  bStack_9b = (byte)((unkuint10)fVar9 >> 0x48);
  bStack_8f = (byte)((unkuint10)param_4 >> 0x48);
  if (iStack_12c == -0x80000000 && ((uStack_128 & 0x7fff) == 0x7fff && local_130 == 0)) {
    fVar13 = (float10)1;
    fVar7 = (float10)0;
    if ((local_140 == 0 && (uStack_138 & 0x7fff) == 0x7fff) && iStack_13c == -0x80000000) {
      fVar7 = fVar13;
    }
LAB_004242aa:
    fVar9 = ABS(fVar13);
    if ((bStack_9b & 0x80) != 0) {
      fVar9 = -ABS(fVar13);
    }
    param_4 = ABS(fVar7);
    if ((bStack_8f & 0x80) != 0) {
      param_4 = -ABS(fVar7);
    }
    if (NAN(fVar8)) {
      fVar8 = (float10)0;
      if ((bStack_a7 & 0x80) != 0) {
        fVar8 = -(float10)0;
      }
    }
    if (NAN(fVar10)) {
      fVar10 = (float10)0;
      if ((bStack_b3 & 0x80) != 0) {
        fVar10 = -(float10)0;
      }
    }
  }
  else {
    fVar13 = (float10)0;
    fVar7 = (float10)1;
    if ((local_140 == 0 && (uStack_138 & 0x7fff) == 0x7fff) && iStack_13c == -0x80000000)
    goto LAB_004242aa;
    if (!bVar1) {
      uStack_148 = (ushort)((unkuint10)fVar3 >> 0x40);
      iStack_14c = (int)((unkuint10)fVar3 >> 0x20);
      local_150 = SUB104(fVar3,0);
      if (iStack_14c != -0x80000000 || ((uStack_148 & 0x7fff) != 0x7fff || local_150 != 0)) {
        uStack_158 = (ushort)((unkuint10)fVar4 >> 0x40);
        iStack_15c = (int)((unkuint10)fVar4 >> 0x20);
        local_160 = SUB104(fVar4,0);
        if (iStack_15c != -0x80000000 || ((uStack_158 & 0x7fff) != 0x7fff || local_160 != 0)) {
          uStack_168 = (ushort)((unkuint10)fVar5 >> 0x40);
          iStack_16c = (int)((unkuint10)fVar5 >> 0x20);
          local_170 = SUB104(fVar5,0);
          if (iStack_16c != -0x80000000 || ((uStack_168 & 0x7fff) != 0x7fff || local_170 != 0)) {
            uStack_178 = (ushort)((unkuint10)fVar6 >> 0x40);
            iStack_17c = (int)((unkuint10)fVar6 >> 0x20);
            local_180 = SUB104(fVar6,0);
            if (iStack_17c != -0x80000000 || ((uStack_178 & 0x7fff) != 0x7fff || local_180 != 0))
            goto LAB_0042432e;
          }
        }
      }
      if (NAN(fVar8)) {
        fVar8 = (float10)0;
        if ((bStack_a7 & 0x80) != 0) {
          fVar8 = -(float10)0;
        }
      }
      if (NAN(fVar10)) {
        fVar10 = (float10)0;
        if ((bStack_b3 & 0x80) != 0) {
          fVar10 = -(float10)0;
        }
      }
      if (NAN(fVar9)) {
        fVar9 = (float10)0;
        if ((bStack_9b & 0x80) != 0) {
          fVar9 = -(float10)0;
        }
      }
      if (NAN(param_4)) {
        param_4 = (float10)0;
        if ((bStack_8f & 0x80) != 0) {
          param_4 = -(float10)0;
        }
      }
    }
  }
  pfVar2 = &local_2c;
  fVar11 = (fVar8 * fVar9 - fVar10 * param_4) * (float10)INFINITY;
  fVar12 = (fVar10 * fVar9 + fVar8 * param_4) * (float10)INFINITY;
LAB_0042432e:
  *pfVar2 = fVar12;
  param_1->real = fVar11;
  param_1->imag = fVar12;
  return (char)param_1;
}

