
float10 * __cdecl add_f80(float10 *__return_storage_ptr__,float10 param_1,float10 param_2)

{
  float10 *pfVar1;
  uint uVar2;
  int iVar3;
  byte bVar4;
  uint uVar5;
  float10 *pfVar6;
  uint uVar7;
  float10 *pfVar8;
  uint uVar9;
  uint uVar10;
  byte bVar11;
  uint uVar12;
  bool bVar13;
  float10 *in_stack_00000008;
  uint in_stack_00000016;
  uint local_188;
  uint local_174;
  uint local_168;
  float10 *local_100;
  float10 *pfStack_fc;
  ushort uStack_f8;
  uint local_d8 [6];
  float10 *local_c0;
  uint local_bc [11];
  float10 *local_90 [2];
  int local_88 [6];
  float10 *local_70 [2];
  int local_68 [14];
  float10 *local_30;
  uint local_2c [7];
  
  uStack_f8 = (ushort)(in_stack_00000016 >> 0x10);
  pfVar1 = (float10 *)(uint)uStack_f8;
  pfVar6 = (float10 *)(uint)param_1._0_2_;
  uVar2 = (uint)pfVar1 & 0x7fff;
  uVar7 = (uint)pfVar6 & 0x7fff;
  pfStack_fc = (float10 *)(CONCAT46(in_stack_00000016,param_1._4_6_) >> 0x20);
  local_100 = (float10 *)((unkuint10)param_1 >> 0x20);
  uVar12 = (uVar7 - 0x8000) + (uint)((float10 *)0x7fffffff < in_stack_00000008) & 0xffff;
  bVar13 = true;
  if (0x7fff < uVar12 &&
      (uint)(in_stack_00000008 + -0x8000000 < (float10 *)0x80000000 ||
            in_stack_00000008 < (float10 *)(uint)(__return_storage_ptr__ == (float10 *)0x0)) <=
      uVar12 - 0x8000) {
    uVar12 = (uVar2 - 0x8000) + (uint)((float10 *)0x7fffffff < pfStack_fc) & 0xffff;
    bVar13 = uVar12 < 0x8000 ||
             uVar12 - 0x8000 <
             (uint)(pfStack_fc + -0x8000000 < (float10 *)0x80000000 ||
                   pfStack_fc < (float10 *)(uint)(local_100 == (float10 *)0x0));
  }
  if (bVar13) {
    if (0x7fff < uVar7 ||
        0x7fff - uVar7 <
        (uint)((float10 *)0x80000000 < in_stack_00000008 ||
              0x80000000U - (int)in_stack_00000008 <
              (uint)(__return_storage_ptr__ != (float10 *)0x0))) {
      return pfVar6;
    }
    if (0x7fff < uVar2 ||
        0x7fff - uVar2 <
        (uint)((float10 *)0x80000000 < pfStack_fc ||
              0x80000000U - (int)pfStack_fc < (uint)(local_100 != (float10 *)0x0))) {
      return pfVar1;
    }
    if ((uVar7 == 0x7fff && __return_storage_ptr__ == (float10 *)0x0) &&
        in_stack_00000008 == (float10 *)0x80000000) {
      return (float10 *)
             ((uStack_f8 ^ param_1._0_2_) ^ 0x8000 | (uint)local_100 ^ (uint)__return_storage_ptr__
             | (uint)pfStack_fc ^ (uint)in_stack_00000008);
    }
    if ((uVar2 == 0x7fff && local_100 == (float10 *)0x0) && pfStack_fc == (float10 *)0x80000000) {
      return pfStack_fc;
    }
    if ((__return_storage_ptr__ == (float10 *)0x0 && (param_1._0_2_ & 0x7fff) == 0) &&
        in_stack_00000008 == (float10 *)0x0) {
      pfStack_fc = (float10 *)(uVar2 | (uint)local_100 | (uint)pfStack_fc);
      if (pfStack_fc == (float10 *)0x0) {
        return (float10 *)(uint)(uStack_f8 & param_1._0_2_);
      }
      return pfStack_fc;
    }
    if ((local_100 == (float10 *)0x0 && (in_stack_00000016 & 0x7fff0000) == 0) &&
        pfStack_fc == (float10 *)0x0) {
      return (float10 *)0x0;
    }
  }
  pfVar8 = pfVar6;
  local_70[0] = __return_storage_ptr__;
  local_70[1] = in_stack_00000008;
  if (uVar7 < uVar2 ||
      uVar7 - uVar2 <
      (uint)(in_stack_00000008 < pfStack_fc ||
            (uint)((int)in_stack_00000008 - (int)pfStack_fc) <
            (uint)(__return_storage_ptr__ < local_100))) {
    pfVar8 = pfVar1;
    pfVar1 = pfVar6;
    local_70[0] = local_100;
    local_100 = __return_storage_ptr__;
    local_70[1] = pfStack_fc;
    pfStack_fc = in_stack_00000008;
  }
  local_168 = (uint)pfVar1 & 0x7fff;
  uVar2 = (uint)pfVar8 & 0x7fff;
  if (uVar2 == 0) {
    iVar3 = 0x1f;
    if (local_70[0] != (float10 *)0x0) {
      for (; (uint)local_70[0] >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    local_68[1] = 0;
    local_68[0] = 0;
    bVar4 = 0x3f;
    if (local_70[0] != (float10 *)0x0) {
      bVar4 = (byte)iVar3;
    }
    iVar3 = 0x1f;
    if (local_70[1] != (float10 *)0x0) {
      for (; (uint)local_70[1] >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    local_88[2] = 0;
    local_88[3] = 0;
    local_88[4] = 0;
    local_88[5] = 0;
    bVar4 = (bVar4 ^ 0x1f) + 0x20;
    if (local_70[1] != (float10 *)0x0) {
      bVar4 = (byte)iVar3 ^ 0x1f;
    }
    bVar4 = bVar4 + 0x80;
    iVar3 = (int)(char)-(bVar4 >> 3 & 0xc);
    uVar2 = *(uint *)((int)local_70 + iVar3 + 4);
    local_70[1] = (float10 *)
                  (uVar2 << (bVar4 & 0x1f) |
                  *(uint *)((int)local_70 + iVar3) >> 0x20 - (bVar4 & 0x1f));
    local_70[0] = (float10 *)(*(uint *)((int)local_70 + iVar3) << (bVar4 & 0x1f));
    local_174 = (*(int *)((int)local_68 + iVar3) << (bVar4 & 0x1f) | uVar2 >> 0x20 - (bVar4 & 0x1f))
                & 0xffff;
    uVar2 = 1 - (bVar4 & 0x7f);
  }
  else {
    local_174 = 0;
  }
  if (local_168 == 0) {
    local_88[1] = 0;
    local_88[0] = 0;
    local_bc[7] = 0;
    local_bc[8] = 0;
    local_bc[9] = 0;
    local_bc[10] = 0;
    iVar3 = 0x1f;
    if (local_100 != (float10 *)0x0) {
      for (; (uint)local_100 >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    local_90[1] = pfStack_fc;
    local_90[0] = local_100;
    bVar4 = 0x3f;
    if (local_100 != (float10 *)0x0) {
      bVar4 = (byte)iVar3;
    }
    iVar3 = 0x1f;
    if (pfStack_fc != (float10 *)0x0) {
      for (; (uint)pfStack_fc >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    bVar4 = (bVar4 ^ 0x1f) + 0x20;
    if (pfStack_fc != (float10 *)0x0) {
      bVar4 = (byte)iVar3 ^ 0x1f;
    }
    bVar4 = bVar4 + 0x80;
    iVar3 = (int)(char)-(bVar4 >> 3 & 0xc);
    uVar7 = *(uint *)((int)local_90 + iVar3 + 4);
    pfStack_fc = (float10 *)
                 (uVar7 << (bVar4 & 0x1f) |
                 *(uint *)((int)local_90 + iVar3) >> 0x20 - (bVar4 & 0x1f));
    local_100 = (float10 *)(*(uint *)((int)local_90 + iVar3) << (bVar4 & 0x1f));
    uVar7 = (*(int *)((int)local_88 + iVar3) << (bVar4 & 0x1f) | uVar7 >> 0x20 - (bVar4 & 0x1f)) &
            0xffff;
    local_168 = 1 - (bVar4 & 0x7f);
  }
  else {
    uVar7 = 0;
  }
  local_2c[0] = (int)pfStack_fc << 3 | (uint)local_100 >> 0x1d;
  local_30 = (float10 *)((int)local_100 << 3);
  local_188 = (uVar7 & 0x1fff) << 3 | (uint)pfStack_fc >> 0x1d | 4;
  local_168 = uVar2 - local_168;
  if (local_168 != 0) {
    if (local_168 < 0x50) {
      local_68[10] = 0;
      local_68[0xb] = 0;
      local_68[0xc] = 0;
      local_68[0xd] = 0;
      local_2c[1] = local_188;
      bVar11 = (byte)local_168;
      uVar7 = CONCAT11((byte)(0x50 - bVar11) >> 3,0x50 - bVar11) & 0xffff0cff;
      bVar4 = (byte)uVar7;
      iVar3 = (int)(char)-(char)(uVar7 >> 8);
      uVar7 = *(uint *)((int)local_68 + iVar3 + 0x38);
      local_bc[3] = 0;
      local_bc[4] = 0;
      local_bc[5] = 0;
      local_bc[6] = 0;
      local_c0 = local_30;
      local_bc[0] = local_2c[0];
      local_bc[2] = 0;
      local_bc[1] = local_188;
      uVar9 = (uint)((byte)(local_168 >> 3) & 0xc);
      uVar12 = *(uint *)((int)local_bc + uVar9 + 4);
      local_2c[0] = *(uint *)((int)local_bc + uVar9) >> (bVar11 & 0x1f) |
                    uVar12 << 0x20 - (bVar11 & 0x1f);
      local_30 = (float10 *)
                 (*(uint *)((int)local_d8 + uVar9 + 0x18) >> (bVar11 & 0x1f) |
                  *(uint *)((int)local_bc + uVar9) << 0x20 - (bVar11 & 0x1f) |
                 (uint)((uVar7 << (bVar4 & 0x1f) != 0 ||
                        ((*(int *)((int)local_2c + iVar3 + 4) << (bVar4 & 0x1f) |
                         *(uint *)((int)local_2c + iVar3) >> 0x20 - (bVar4 & 0x1f)) & 0xffff) != 0)
                       || (*(uint *)((int)local_2c + iVar3) << (bVar4 & 0x1f) != 0 ||
                          uVar7 >> 0x20 - (bVar4 & 0x1f) != 0)));
      local_188 = (uVar12 >> (bVar11 & 0x1f) |
                  *(int *)((int)local_bc + uVar9 + 8) << 0x20 - (bVar11 & 0x1f)) & 0xffff;
    }
    else {
      local_2c[0] = 0;
      local_30 = (float10 *)0x1;
      local_188 = 0;
    }
  }
  uVar12 = (int)local_70[1] << 3 | (uint)local_70[0] >> 0x1d;
  local_70[0] = (float10 *)((int)local_70[0] * 8);
  uVar7 = (local_174 & 0x1fff) << 3 | (uint)local_70[1] >> 0x1d | 4;
  if (((int)(short)(uStack_f8 ^ param_1._0_2_) & 0x80000000U) == 0) {
    local_68[6] = (int)local_70[0] + (int)local_30;
    local_68[7] = local_2c[0] + uVar12 + (uint)CARRY4((uint)local_70[0],(uint)local_30);
    uVar7 = local_188 + uVar7 +
            (uint)(CARRY4(local_2c[0],uVar12) ||
                  CARRY4(local_2c[0] + uVar12,(uint)CARRY4((uint)local_70[0],(uint)local_30)));
    local_68[8] = uVar7 & 0xffff;
    if ((uVar7 & 8) != 0) {
      uVar7 = local_68[7] * -0x80000000;
      local_68[8] = (uint)local_68[8] >> 1;
      local_68[7] = (uint)local_68[7] >> 1;
      local_68[6] = (uint)local_68[6] >> 1 | uVar7 | (uint)local_30 & 1;
      uVar2 = uVar2 + 1;
    }
  }
  else {
    local_68[6] = (int)local_70[0] - (int)local_30;
    local_68[7] = (uVar12 - local_2c[0]) - (uint)(local_70[0] < local_30);
    uVar9 = (uVar7 - local_188) -
            (uint)(uVar12 < local_2c[0] || uVar12 - local_2c[0] < (uint)(local_70[0] < local_30));
    if (uVar12 == local_2c[0] && (uVar7 == local_188 && local_70[0] == local_30)) {
      return local_30;
    }
    local_68[8] = uVar9 & 0xffff;
    if ((uint)local_68[8] < 4) {
      uVar12 = uVar9 * 0x10000 | (uint)local_68[7] >> 0x10;
      uVar7 = 0x1f;
      if (uVar12 != 0) {
        for (; uVar12 >> uVar7 == 0; uVar7 = uVar7 - 1) {
        }
      }
      local_68[2] = 0;
      local_68[3] = 0;
      local_68[4] = 0;
      local_68[5] = 0;
      uVar10 = local_68[7] * 0x10000 | (uint)local_68[6] >> 0x10;
      uVar9 = 0x1f;
      if (uVar10 != 0) {
        for (; uVar10 >> uVar9 == 0; uVar9 = uVar9 - 1) {
        }
      }
      uVar9 = uVar9 ^ 0x1f | 0x20;
      if (uVar12 != 0) {
        uVar9 = uVar7 ^ 0x1f;
      }
      local_68[6] = local_68[6] * 0x10000;
      uVar7 = 0x1f;
      if (local_68[6] != 0) {
        for (; (uint)local_68[6] >> uVar7 == 0; uVar7 = uVar7 - 1) {
        }
      }
      uVar5 = 0x40;
      if (local_68[6] != 0) {
        uVar5 = uVar7 ^ 0x1f;
      }
      uVar7 = uVar5 + 0x40;
      if (uVar10 != 0 || uVar12 != 0) {
        uVar7 = uVar9;
      }
      bVar4 = (byte)(uVar7 - 0xd);
      uVar2 = uVar2 - (uVar7 - 0xd);
      iVar3 = (int)(char)-(bVar4 >> 3 & 0xc);
      local_68[6] = *(uint *)((int)local_68 + iVar3 + 0x18);
      uVar7 = *(uint *)((int)local_68 + iVar3 + 0x1c);
      local_68[7] = uVar7 << (bVar4 & 0x1f) | (uint)local_68[6] >> 0x20 - (bVar4 & 0x1f);
      local_68[6] = local_68[6] << (bVar4 & 0x1f);
      local_68[8] = (*(int *)((int)local_68 + iVar3 + 0x20) << (bVar4 & 0x1f) |
                    uVar7 >> 0x20 - (bVar4 & 0x1f)) & 0xffff;
      goto joined_r0x00429ee0;
    }
  }
  if (0x7ffe < (int)uVar2) {
    return (float10 *)((uint)pfVar8 & 0x8000 | 0x7fff);
  }
joined_r0x00429ee0:
  if ((int)uVar2 < 1) {
    local_d8[0] = local_68[8];
    local_d8[1] = 0;
    bVar4 = 4 - (char)uVar2;
    local_d8[2] = 0;
    local_d8[3] = 0;
    local_d8[4] = 0;
    local_d8[5] = 0;
    uVar2 = (uint)(bVar4 >> 3 & 0xc);
    bVar4 = bVar4 & 0x1f;
    pfVar1 = (float10 *)
             (*(uint *)((int)local_d8 + uVar2) >> bVar4 |
              *(int *)((int)local_d8 + uVar2 + 4) << 0x20 - bVar4 | (uint)pfVar8 & 0x8000);
  }
  else {
    pfVar1 = (float10 *)
             ((uint)(4 < (local_68[6] & 7U)) + (local_68[7] << 0x1d | (uint)local_68[6] >> 3));
  }
  return pfVar1;
}

