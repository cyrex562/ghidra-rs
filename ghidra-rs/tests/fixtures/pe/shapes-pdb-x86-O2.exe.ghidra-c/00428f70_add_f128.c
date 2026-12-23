
float16 * __cdecl add_f128(float16 *__return_storage_ptr__,float16 param_1,float16 param_2)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  byte bVar4;
  byte bVar5;
  byte bVar6;
  float16 *in_ECX;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint in_EDX;
  uint uVar10;
  uint uVar11;
  float16 *pfVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  bool bVar16;
  uint in_stack_00000008;
  uint local_114;
  uint local_110;
  uint local_104;
  uint local_100;
  uint local_f4;
  uint local_f0;
  float16 *local_ec;
  uint local_e8;
  uint local_e0 [4];
  undefined1 local_d0 [16];
  undefined1 local_c0 [16];
  uint local_b0 [4];
  undefined1 local_a0 [16];
  uint local_90 [8];
  undefined1 local_70 [16];
  undefined1 local_60 [16];
  uint local_50;
  float16 *local_4c;
  uint local_48 [2];
  undefined1 local_40 [16];
  uint local_30;
  float16 *local_2c;
  uint local_28 [6];
  
  uVar7 = param_2._0_4_ & 0x7fffffff;
  uVar8 = param_1._0_4_ & 0x7fffffff;
  bVar16 = true;
  if (0x8000ffff < uVar8 + 0x80010000 &&
      (in_stack_00000008 < (__return_storage_ptr__ < (float16 *)(uint)(in_EDX == 0))) <= uVar8) {
    bVar16 = uVar7 + 0x80010000 < 0x80010000 ||
             uVar7 < (param_1._12_4_ < (param_1._8_4_ < (float16 *)(uint)(param_1._4_4_ == 0)));
  }
  if (bVar16) {
    uVar10 = in_EDX;
    pfVar12 = __return_storage_ptr__;
    uVar14 = in_stack_00000008;
    if (0x7ffeffff < uVar8 &&
        (uint)(in_stack_00000008 < (__return_storage_ptr__ < (float16 *)(uint)(in_EDX == 0))) <=
        uVar8 + 0x80010000) {
      param_2._0_4_ = param_1._0_4_ | 0x8000;
      goto LAB_004297d6;
    }
    if (uVar7 < 0x7fff0000 ||
        uVar7 + 0x80010000 <
        (uint)(param_1._12_4_ < (param_1._8_4_ < (float16 *)(uint)(param_1._4_4_ == 0)))) {
      if ((uVar8 == 0x7fff0000 && __return_storage_ptr__ == (float16 *)0x0) &&
          (in_EDX == 0 && in_stack_00000008 == 0)) {
        uVar7 = param_2._0_4_ ^ param_1._0_4_;
        param_2._0_4_ = 0x7fff8000;
        bVar16 = uVar7 != 0x80000000;
        if ((bVar16 || param_1._8_4_ != __return_storage_ptr__) ||
            (param_1._12_4_ != in_stack_00000008 || param_1._4_4_ != in_EDX)) {
          param_2._0_4_ = param_1._0_4_;
        }
        if ((!bVar16 && param_1._8_4_ == __return_storage_ptr__) &&
            (param_1._12_4_ == in_stack_00000008 && param_1._4_4_ == in_EDX)) {
          pfVar12 = (float16 *)0x0;
          uVar10 = 0;
          uVar14 = 0;
        }
        goto LAB_004297d6;
      }
      if ((uVar7 != 0x7fff0000 || param_1._8_4_ != (float16 *)0x0) ||
          (param_1._4_4_ != 0 || param_1._12_4_ != 0)) {
        if ((in_EDX == 0 && in_stack_00000008 == 0) &&
            (__return_storage_ptr__ == (float16 *)0x0 && uVar8 == 0)) {
          uVar10 = param_1._4_4_;
          pfVar12 = param_1._8_4_;
          uVar14 = param_1._12_4_;
          if ((param_1._4_4_ == 0 && param_1._12_4_ == 0) &&
              (uVar7 == 0 && param_1._8_4_ == (float16 *)0x0)) {
            param_2._0_4_ = param_2._0_4_ & param_1._0_4_;
            uVar10 = param_1._4_4_ & in_EDX;
            pfVar12 = (float16 *)((uint)param_1._8_4_ & (uint)__return_storage_ptr__);
            uVar14 = param_1._12_4_ & in_stack_00000008;
          }
          goto LAB_004297d6;
        }
        if ((param_1._4_4_ == 0 && param_1._12_4_ == 0) &&
            (param_1._8_4_ == (float16 *)0x0 && uVar7 == 0)) {
          param_2._0_4_ = param_1._0_4_;
          goto LAB_004297d6;
        }
        goto LAB_00429127;
      }
    }
    else {
      param_2._0_4_ = param_2._0_4_ | 0x8000;
    }
    uVar10 = param_1._4_4_;
    pfVar12 = param_1._8_4_;
    uVar14 = param_1._12_4_;
    goto LAB_004297d6;
  }
LAB_00429127:
  uVar10 = param_1._0_4_;
  local_48[1] = param_2._0_4_;
  local_114 = in_EDX;
  local_ec = __return_storage_ptr__;
  local_f0 = in_stack_00000008;
  if (uVar8 < uVar7 ||
      uVar8 - uVar7 <
      (uint)(in_stack_00000008 < param_1._12_4_ ||
            in_stack_00000008 - param_1._12_4_ <
            (uint)(__return_storage_ptr__ < param_1._8_4_ ||
                  (uint)((int)__return_storage_ptr__ - (int)param_1._8_4_) <
                  (uint)(in_EDX < param_1._4_4_)))) {
    uVar10 = param_2._0_4_;
    local_48[1] = param_1._0_4_;
    local_114 = param_1._4_4_;
    param_1._4_4_ = in_EDX;
    local_ec = param_1._8_4_;
    param_1._8_4_ = __return_storage_ptr__;
    local_f0 = param_1._12_4_;
    param_1._12_4_ = in_stack_00000008;
  }
  local_28[1] = uVar10 & 0xffff;
  local_f4 = local_48[1] >> 0x10 & 0x7fff;
  local_e8 = uVar10 >> 0x10 & 0x7fff;
  if (local_e8 == 0) {
    iVar3 = 0x1f;
    if (local_f0 != 0) {
      for (; local_f0 >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (local_28[1] != 0) {
      for (; local_28[1] >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    local_28[0] = local_f0;
    bVar6 = (byte)iVar3 ^ 0x1f | 0x20;
    if (local_28[1] != 0) {
      bVar6 = (byte)iVar1 ^ 0x1f;
    }
    iVar3 = 0x1f;
    if (local_114 != 0) {
      for (; local_114 >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    bVar5 = 0x3f;
    if (local_114 != 0) {
      bVar5 = (byte)iVar3;
    }
    iVar3 = 0x1f;
    if (local_ec != (float16 *)0x0) {
      for (; (uint)local_ec >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    bVar4 = (byte)iVar3 ^ 0x1f;
    if (local_ec == (float16 *)0x0) {
      bVar4 = (bVar5 ^ 0x1f) + 0x20;
    }
    local_30 = local_114;
    local_40 = (undefined1  [16])0x0;
    local_2c = local_ec;
    bVar5 = bVar4 + 0x40;
    if (local_f0 != 0 || local_28[1] != 0) {
      bVar5 = bVar6;
    }
    bVar5 = bVar5 - 0xf;
    local_e8 = 1 - bVar5;
    iVar3 = (int)(char)-(bVar5 >> 3 & 0xc);
    uVar7 = *(uint *)((int)local_28 + iVar3 + -4);
    local_28[1] = *(int *)((int)local_28 + iVar3 + 4) << (bVar5 & 0x1f) |
                  *(uint *)((int)local_28 + iVar3) >> 0x20 - (bVar5 & 0x1f);
    local_f0 = *(uint *)((int)local_28 + iVar3) << (bVar5 & 0x1f) | uVar7 >> 0x20 - (bVar5 & 0x1f);
    local_ec = (float16 *)
               (uVar7 << (bVar5 & 0x1f) |
               *(uint *)(local_40 + iVar3 + 0x10) >> 0x20 - (bVar5 & 0x1f));
    local_114 = *(uint *)(local_40 + iVar3 + 0x10) << (bVar5 & 0x1f);
    if (local_f4 == 0) goto LAB_004292bf;
LAB_004291b9:
    local_48[1] = local_48[1] & 0xffff;
  }
  else {
    if (local_f4 != 0) goto LAB_004291b9;
LAB_004292bf:
    local_48[1] = local_48[1] & 0xffff;
    iVar3 = 0x1f;
    if (local_48[1] != 0) {
      for (; local_48[1] >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (param_1._12_4_ != 0) {
      for (; param_1._12_4_ >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar6 = (byte)iVar1 ^ 0x1f | 0x20;
    if (local_48[1] != 0) {
      bVar6 = (byte)iVar3 ^ 0x1f;
    }
    iVar3 = 0x1f;
    if (param_1._4_4_ != 0) {
      for (; param_1._4_4_ >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    local_48[0] = param_1._12_4_;
    bVar5 = 0x3f;
    if (param_1._4_4_ != 0) {
      bVar5 = (byte)iVar3;
    }
    iVar3 = 0x1f;
    if (param_1._8_4_ != (float16 *)0x0) {
      for (; (uint)param_1._8_4_ >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    bVar4 = (byte)iVar3 ^ 0x1f;
    if (param_1._8_4_ == (float16 *)0x0) {
      bVar4 = (bVar5 ^ 0x1f) + 0x20;
    }
    bVar5 = bVar4 + 0x40;
    if (param_1._12_4_ != 0 || local_48[1] != 0) {
      bVar5 = bVar6;
    }
    bVar5 = bVar5 - 0xf;
    local_4c = param_1._8_4_;
    local_60 = (undefined1  [16])0x0;
    local_50 = param_1._4_4_;
    iVar3 = (int)(char)-(bVar5 >> 3 & 0xc);
    local_f4 = 1 - bVar5;
    uVar7 = *(uint *)((int)local_48 + iVar3 + -4);
    local_48[1] = *(int *)((int)local_48 + iVar3 + 4) << (bVar5 & 0x1f) |
                  *(uint *)((int)local_48 + iVar3) >> 0x20 - (bVar5 & 0x1f);
    param_1._12_4_ =
         *(uint *)((int)local_48 + iVar3) << (bVar5 & 0x1f) | uVar7 >> 0x20 - (bVar5 & 0x1f);
    param_1._8_4_ =
         (float16 *)
         (uVar7 << (bVar5 & 0x1f) | *(uint *)(local_60 + iVar3 + 0x10) >> 0x20 - (bVar5 & 0x1f));
    param_1._4_4_ = *(uint *)(local_60 + iVar3 + 0x10) << (bVar5 & 0x1f);
  }
  local_110 = param_1._12_4_ << 3 | (uint)param_1._8_4_ >> 0x1d;
  local_104 = (int)param_1._8_4_ << 3 | param_1._4_4_ >> 0x1d;
  local_90[0] = param_1._4_4_ << 3;
  local_100 = local_48[1] << 3 | param_1._12_4_ >> 0x1d | 0x80000;
  local_f4 = local_e8 - local_f4;
  if (local_f4 != 0) {
    if (local_f4 < 0x80) {
      local_a0 = (undefined1  [16])0x0;
      local_90[1] = local_104;
      local_90[3] = local_100;
      local_90[2] = local_110;
      bVar6 = (byte)local_f4;
      uVar7 = CONCAT11((byte)-bVar6 >> 3,-bVar6) & 0xffff0cff;
      bVar5 = (byte)uVar7;
      iVar3 = (int)(char)-(char)(uVar7 >> 8);
      uVar7 = *(uint *)((int)local_90 + iVar3 + 8);
      uVar8 = *(uint *)((int)local_90 + iVar3 + 4);
      local_90[4] = local_90[0];
      local_70 = (undefined1  [16])0x0;
      local_90[5] = local_104;
      local_90[7] = local_100;
      uVar9 = (uint)(bVar6 >> 3 & 0xc);
      local_90[6] = local_110;
      uVar14 = *(uint *)((int)local_90 + uVar9 + 0x18);
      local_100 = *(uint *)((int)local_90 + uVar9 + 0x1c);
      local_110 = uVar14 >> (bVar6 & 0x1f) | local_100 << 0x20 - (bVar6 & 0x1f);
      local_100 = local_100 >> (bVar6 & 0x1f);
      uVar2 = *(uint *)((int)local_90 + uVar9 + 0x14);
      local_104 = uVar2 >> (bVar6 & 0x1f) | uVar14 << 0x20 - (bVar6 & 0x1f);
      local_90[0] = *(uint *)((int)local_90 + uVar9 + 0x10) >> (bVar6 & 0x1f) |
                    uVar2 << 0x20 - (bVar6 & 0x1f) |
                    (uint)(((uVar8 | *(uint *)((int)local_90 + iVar3 + 0xc)) << (bVar5 & 0x1f) != 0
                           || (*(uint *)((int)local_90 + iVar3) | uVar7) >> 0x20 - (bVar5 & 0x1f) !=
                              0) || (*(uint *)((int)local_90 + iVar3) << (bVar5 & 0x1f) != 0 ||
                                    (uVar7 << (bVar5 & 0x1f) != 0 ||
                                    uVar8 >> 0x20 - (bVar5 & 0x1f) != 0)));
    }
    else {
      local_90[0] = 1;
      local_104 = 0;
      local_110 = 0;
      local_100 = 0;
    }
  }
  uVar10 = uVar10 & 0x80000000;
  uVar7 = local_f0 << 3 | (uint)local_ec >> 0x1d;
  uVar8 = (int)local_ec << 3 | local_114 >> 0x1d;
  local_114 = local_114 * 8;
  uVar14 = local_28[1] << 3 | local_f0 >> 0x1d | 0x80000;
  if ((int)(param_2._0_4_ ^ param_1._0_4_) < 0) {
    local_b0[0] = local_114 - local_90[0];
    local_b0[1] = (uVar8 - local_104) - (uint)(local_114 < local_90[0]);
    uVar2 = (uint)(uVar8 < local_104 || uVar8 - local_104 < (uint)(local_114 < local_90[0]));
    local_b0[2] = (uVar7 - local_110) - uVar2;
    local_b0[3] = (uVar14 - local_100) - (uint)(uVar7 < local_110 || uVar7 - local_110 < uVar2);
    if ((uVar14 == local_100 && uVar8 == local_104) &&
        (uVar7 == local_110 && local_114 == local_90[0])) {
      param_2._0_4_ = 0;
      uVar10 = 0;
      pfVar12 = (float16 *)0x0;
      uVar14 = 0;
      goto LAB_004297d6;
    }
    if (0x7ffff < local_b0[3]) goto joined_r0x004297c3;
    uVar7 = 0x1f;
    if (local_b0[2] != 0) {
      for (; local_b0[2] >> uVar7 == 0; uVar7 = uVar7 - 1) {
      }
    }
    uVar8 = 0x1f;
    if (local_b0[3] != 0) {
      for (; local_b0[3] >> uVar8 == 0; uVar8 = uVar8 - 1) {
      }
    }
    uVar7 = uVar7 ^ 0x1f | 0x20;
    if (local_b0[3] != 0) {
      uVar7 = uVar8 ^ 0x1f;
    }
    uVar8 = 0x1f;
    if (local_b0[0] != 0) {
      for (; local_b0[0] >> uVar8 == 0; uVar8 = uVar8 - 1) {
      }
    }
    uVar14 = 0x1f;
    if (local_b0[1] != 0) {
      for (; local_b0[1] >> uVar14 == 0; uVar14 = uVar14 - 1) {
      }
    }
    uVar8 = uVar8 ^ 0x1f | 0x20;
    if (local_b0[1] != 0) {
      uVar8 = uVar14 ^ 0x1f;
    }
    local_c0 = (undefined1  [16])0x0;
    uVar8 = uVar8 | 0x40;
    if (local_b0[2] != 0 || local_b0[3] != 0) {
      uVar8 = uVar7;
    }
    uVar8 = uVar8 - 0xc;
    iVar3 = (int)(char)-((byte)(uVar8 >> 3) & 0xc);
    uVar7 = *(uint *)((int)local_b0 + iVar3 + 8);
    bVar6 = (byte)uVar8;
    local_b0[3] = *(int *)((int)local_b0 + iVar3 + 0xc) << (bVar6 & 0x1f) |
                  uVar7 >> 0x20 - (bVar6 & 0x1f);
    uVar14 = *(uint *)((int)local_b0 + iVar3 + 4);
    local_e8 = local_e8 - uVar8;
    local_b0[2] = uVar7 << (bVar6 & 0x1f) | uVar14 >> 0x20 - (bVar6 & 0x1f);
    local_b0[1] = uVar14 << (bVar6 & 0x1f) |
                  *(uint *)((int)local_b0 + iVar3) >> 0x20 - (bVar6 & 0x1f);
    local_b0[0] = *(uint *)((int)local_b0 + iVar3) << (bVar6 & 0x1f);
  }
  else {
    local_b0[0] = local_114 + local_90[0];
    local_b0[1] = local_104 + uVar8 + (uint)CARRY4(local_114,local_90[0]);
    uVar8 = (uint)(CARRY4(local_104,uVar8) ||
                  CARRY4(local_104 + uVar8,(uint)CARRY4(local_114,local_90[0])));
    local_b0[2] = local_110 + uVar7 + uVar8;
    local_b0[3] = local_100 + uVar14 +
                  (uint)(CARRY4(local_110,uVar7) || CARRY4(local_110 + uVar7,uVar8));
    if ((local_b0[3] & 0x100000) != 0) {
      uVar7 = local_b0[1] * -0x80000000;
      local_b0[1] = local_b0[2] * -0x80000000 | local_b0[1] >> 1;
      local_b0[0] = local_b0[0] >> 1 | uVar7 | local_90[0] & 1;
      local_e8 = local_e8 + 1;
      local_b0[2] = local_b0[3] * -0x80000000 | local_b0[2] >> 1;
      local_b0[3] = local_b0[3] >> 1;
    }
joined_r0x004297c3:
    if (0x7ffe < (int)local_e8) {
      param_2._0_4_ = uVar10 | 0x7fff0000;
      uVar10 = 0;
      pfVar12 = (float16 *)0x0;
      uVar14 = 0;
      goto LAB_004297d6;
    }
  }
  if ((int)local_e8 < 1) {
    local_e0[0] = local_b0[0];
    local_d0 = (undefined1  [16])0x0;
    bVar6 = 4 - (char)local_e8;
    local_e0[2] = local_b0[2];
    local_e0[1] = local_b0[1];
    local_e0[3] = local_b0[3];
    uVar2 = (uint)(bVar6 >> 3 & 0xc);
    uVar7 = *(uint *)((int)local_e0 + uVar2 + 0xc);
    uVar8 = *(uint *)((int)local_e0 + uVar2 + 8);
    uVar14 = *(uint *)((int)local_e0 + uVar2 + 4);
    param_2._0_4_ = uVar7 >> (bVar6 & 0x1f) | uVar10;
    uVar10 = *(uint *)((int)local_e0 + uVar2) >> (bVar6 & 0x1f) | uVar14 << 0x20 - (bVar6 & 0x1f);
    pfVar12 = (float16 *)(uVar14 >> (bVar6 & 0x1f) | uVar8 << 0x20 - (bVar6 & 0x1f));
    uVar14 = uVar8 >> (bVar6 & 0x1f) | uVar7 << 0x20 - (bVar6 & 0x1f);
  }
  else {
    uVar2 = local_b0[3] << 0x1d | local_b0[2] >> 3;
    uVar8 = local_b0[2] << 0x1d | local_b0[1] >> 3;
    uVar14 = local_b0[1] << 0x1d | local_b0[0] >> 3;
    uVar7 = (uint)(4 < (local_b0[0] & 7));
    uVar9 = uVar7 + uVar14;
    uVar7 = (uint)CARRY4(uVar7,uVar14);
    uVar13 = uVar8 + uVar7;
    uVar7 = (uint)CARRY4(uVar8,uVar7);
    uVar15 = uVar2 + uVar7;
    uVar11 = (local_b0[0] & 7) == 4 & uVar9;
    uVar8 = (uint)CARRY4(uVar11,uVar9);
    uVar14 = (uint)CARRY4(uVar13,uVar8);
    param_2._0_4_ =
         (local_e8 << 0x10 | local_b0[3] >> 3 & 0xffff | uVar10) + (uint)CARRY4(uVar2,uVar7) +
         (uint)CARRY4(uVar15,uVar14);
    uVar10 = uVar11 + uVar9;
    pfVar12 = (float16 *)(uVar13 + uVar8);
    uVar14 = uVar15 + uVar14;
  }
LAB_004297d6:
  *(uint *)in_ECX = uVar10;
  *(float16 **)((int)in_ECX + 4) = pfVar12;
  *(uint *)((int)in_ECX + 8) = uVar14;
  *(uint *)((int)in_ECX + 0xc) = param_2._0_4_;
  return in_ECX;
}

