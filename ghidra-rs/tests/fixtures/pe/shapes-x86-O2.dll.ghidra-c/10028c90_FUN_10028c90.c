
void __fastcall
FUN_10028c90(uint *param_1,uint param_2,uint param_3,uint param_4,uint param_5,uint param_6,
            uint param_7,uint param_8,uint param_9)

{
  int iVar1;
  int iVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  bool bVar15;
  uint local_114;
  uint local_110;
  uint local_104;
  uint local_100;
  uint local_f4;
  uint local_f0;
  uint local_ec;
  uint local_e8;
  uint local_e0 [4];
  undefined1 local_d0 [16];
  undefined1 local_c0 [16];
  uint local_b0 [4];
  undefined1 local_a0 [16];
  uint local_90 [8];
  undefined1 local_70 [16];
  undefined1 local_60 [16];
  uint local_50 [4];
  undefined1 local_40 [16];
  uint local_30 [8];
  
  uVar6 = param_9 & 0x7fffffff;
  uVar7 = param_5 & 0x7fffffff;
  bVar15 = true;
  if (0x8000ffff < uVar7 + 0x80010000 && (param_4 < (param_3 < (param_2 == 0))) <= uVar7) {
    bVar15 = uVar6 + 0x80010000 < 0x80010000 || uVar6 < (param_8 < (param_7 < (param_6 == 0)));
  }
  if (bVar15) {
    uVar9 = param_2;
    uVar11 = param_3;
    uVar13 = param_4;
    if (0x7ffeffff < uVar7 && (uint)(param_4 < (param_3 < (param_2 == 0))) <= uVar7 + 0x80010000) {
      param_9 = param_5 | 0x8000;
      goto LAB_100294f6;
    }
    if (uVar6 < 0x7fff0000 || uVar6 + 0x80010000 < (uint)(param_8 < (param_7 < (param_6 == 0)))) {
      if ((uVar7 == 0x7fff0000 && param_3 == 0) && (param_2 == 0 && param_4 == 0)) {
        uVar6 = param_9 ^ param_5;
        param_9 = 0x7fff8000;
        bVar15 = uVar6 != 0x80000000;
        if ((bVar15 || param_7 != param_3) || (param_8 != param_4 || param_6 != param_2)) {
          param_9 = param_5;
        }
        if ((!bVar15 && param_7 == param_3) && (param_8 == param_4 && param_6 == param_2)) {
          uVar11 = 0;
          uVar9 = 0;
          uVar13 = 0;
        }
        goto LAB_100294f6;
      }
      if ((uVar6 != 0x7fff0000 || param_7 != 0) || (param_6 != 0 || param_8 != 0)) {
        if ((param_2 == 0 && param_4 == 0) && (param_3 == 0 && uVar7 == 0)) {
          uVar9 = param_6;
          uVar11 = param_7;
          uVar13 = param_8;
          if ((param_6 == 0 && param_8 == 0) && (uVar6 == 0 && param_7 == 0)) {
            param_9 = param_9 & param_5;
            uVar9 = param_6 & param_2;
            uVar11 = param_7 & param_3;
            uVar13 = param_8 & param_4;
          }
          goto LAB_100294f6;
        }
        if ((param_6 == 0 && param_8 == 0) && (param_7 == 0 && uVar6 == 0)) {
          param_9 = param_5;
          goto LAB_100294f6;
        }
        goto LAB_10028e47;
      }
    }
    else {
      param_9 = param_9 | 0x8000;
    }
    uVar9 = param_6;
    uVar11 = param_7;
    uVar13 = param_8;
    goto LAB_100294f6;
  }
LAB_10028e47:
  uVar9 = param_5;
  local_50[3] = param_9;
  local_114 = param_2;
  local_ec = param_3;
  local_f0 = param_4;
  if (uVar7 < uVar6 ||
      uVar7 - uVar6 <
      (uint)(param_4 < param_8 ||
            param_4 - param_8 <
            (uint)(param_3 < param_7 || param_3 - param_7 < (uint)(param_2 < param_6)))) {
    uVar9 = param_9;
    local_50[3] = param_5;
    local_114 = param_6;
    param_6 = param_2;
    local_ec = param_7;
    param_7 = param_3;
    local_f0 = param_8;
    param_8 = param_4;
  }
  local_30[3] = uVar9 & 0xffff;
  local_f4 = local_50[3] >> 0x10 & 0x7fff;
  local_e8 = uVar9 >> 0x10 & 0x7fff;
  if (local_e8 == 0) {
    iVar2 = 0x1f;
    if (local_f0 != 0) {
      for (; local_f0 >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (local_30[3] != 0) {
      for (; local_30[3] >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    local_30[2] = local_f0;
    bVar5 = (byte)iVar2 ^ 0x1f | 0x20;
    if (local_30[3] != 0) {
      bVar5 = (byte)iVar1 ^ 0x1f;
    }
    iVar2 = 0x1f;
    if (local_114 != 0) {
      for (; local_114 >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar4 = 0x3f;
    if (local_114 != 0) {
      bVar4 = (byte)iVar2;
    }
    iVar2 = 0x1f;
    if (local_ec != 0) {
      for (; local_ec >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar3 = (byte)iVar2 ^ 0x1f;
    if (local_ec == 0) {
      bVar3 = (bVar4 ^ 0x1f) + 0x20;
    }
    local_30[0] = local_114;
    local_40 = (undefined1  [16])0x0;
    local_30[1] = local_ec;
    bVar4 = bVar3 + 0x40;
    if (local_f0 != 0 || local_30[3] != 0) {
      bVar4 = bVar5;
    }
    bVar4 = bVar4 - 0xf;
    local_e8 = 1 - bVar4;
    iVar2 = (int)(char)-(bVar4 >> 3 & 0xc);
    uVar6 = *(uint *)((int)local_30 + iVar2 + 8);
    uVar7 = *(uint *)((int)local_30 + iVar2 + 4);
    local_30[3] = *(int *)((int)local_30 + iVar2 + 0xc) << (bVar4 & 0x1f) |
                  uVar6 >> 0x20 - (bVar4 & 0x1f);
    local_f0 = uVar6 << (bVar4 & 0x1f) | uVar7 >> 0x20 - (bVar4 & 0x1f);
    local_ec = uVar7 << (bVar4 & 0x1f) | *(uint *)((int)local_30 + iVar2) >> 0x20 - (bVar4 & 0x1f);
    local_114 = *(uint *)((int)local_30 + iVar2) << (bVar4 & 0x1f);
    if (local_f4 == 0) goto LAB_10028fdf;
LAB_10028ed9:
    local_50[3] = local_50[3] & 0xffff;
  }
  else {
    if (local_f4 != 0) goto LAB_10028ed9;
LAB_10028fdf:
    local_50[3] = local_50[3] & 0xffff;
    iVar2 = 0x1f;
    if (local_50[3] != 0) {
      for (; local_50[3] >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (param_8 != 0) {
      for (; param_8 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar5 = (byte)iVar1 ^ 0x1f | 0x20;
    if (local_50[3] != 0) {
      bVar5 = (byte)iVar2 ^ 0x1f;
    }
    iVar2 = 0x1f;
    if (param_6 != 0) {
      for (; param_6 >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    local_50[2] = param_8;
    bVar4 = 0x3f;
    if (param_6 != 0) {
      bVar4 = (byte)iVar2;
    }
    iVar2 = 0x1f;
    if (param_7 != 0) {
      for (; param_7 >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar3 = (byte)iVar2 ^ 0x1f;
    if (param_7 == 0) {
      bVar3 = (bVar4 ^ 0x1f) + 0x20;
    }
    bVar4 = bVar3 + 0x40;
    if (param_8 != 0 || local_50[3] != 0) {
      bVar4 = bVar5;
    }
    bVar4 = bVar4 - 0xf;
    local_50[1] = param_7;
    local_60 = (undefined1  [16])0x0;
    local_50[0] = param_6;
    iVar2 = (int)(char)-(bVar4 >> 3 & 0xc);
    local_f4 = 1 - bVar4;
    uVar6 = *(uint *)((int)local_50 + iVar2 + 8);
    uVar7 = *(uint *)((int)local_50 + iVar2 + 4);
    local_50[3] = *(int *)((int)local_50 + iVar2 + 0xc) << (bVar4 & 0x1f) |
                  uVar6 >> 0x20 - (bVar4 & 0x1f);
    param_8 = uVar6 << (bVar4 & 0x1f) | uVar7 >> 0x20 - (bVar4 & 0x1f);
    param_7 = uVar7 << (bVar4 & 0x1f) | *(uint *)((int)local_50 + iVar2) >> 0x20 - (bVar4 & 0x1f);
    param_6 = *(uint *)((int)local_50 + iVar2) << (bVar4 & 0x1f);
  }
  local_110 = param_8 << 3 | param_7 >> 0x1d;
  local_104 = param_7 << 3 | param_6 >> 0x1d;
  local_90[0] = param_6 << 3;
  local_100 = local_50[3] << 3 | param_8 >> 0x1d | 0x80000;
  local_f4 = local_e8 - local_f4;
  if (local_f4 != 0) {
    if (local_f4 < 0x80) {
      local_a0 = (undefined1  [16])0x0;
      local_90[1] = local_104;
      local_90[3] = local_100;
      local_90[2] = local_110;
      bVar5 = (byte)local_f4;
      uVar6 = CONCAT11((byte)-bVar5 >> 3,-bVar5) & 0xffff0cff;
      bVar4 = (byte)uVar6;
      iVar2 = (int)(char)-(char)(uVar6 >> 8);
      uVar6 = *(uint *)((int)local_90 + iVar2 + 8);
      uVar7 = *(uint *)((int)local_90 + iVar2 + 4);
      local_90[4] = local_90[0];
      local_70 = (undefined1  [16])0x0;
      local_90[5] = local_104;
      local_90[7] = local_100;
      uVar8 = (uint)(bVar5 >> 3 & 0xc);
      local_90[6] = local_110;
      uVar11 = *(uint *)((int)local_90 + uVar8 + 0x18);
      local_100 = *(uint *)((int)local_90 + uVar8 + 0x1c);
      local_110 = uVar11 >> (bVar5 & 0x1f) | local_100 << 0x20 - (bVar5 & 0x1f);
      local_100 = local_100 >> (bVar5 & 0x1f);
      uVar13 = *(uint *)((int)local_90 + uVar8 + 0x14);
      local_104 = uVar13 >> (bVar5 & 0x1f) | uVar11 << 0x20 - (bVar5 & 0x1f);
      local_90[0] = *(uint *)((int)local_90 + uVar8 + 0x10) >> (bVar5 & 0x1f) |
                    uVar13 << 0x20 - (bVar5 & 0x1f) |
                    (uint)(((uVar7 | *(uint *)((int)local_90 + iVar2 + 0xc)) << (bVar4 & 0x1f) != 0
                           || (*(uint *)((int)local_90 + iVar2) | uVar6) >> 0x20 - (bVar4 & 0x1f) !=
                              0) || (*(uint *)((int)local_90 + iVar2) << (bVar4 & 0x1f) != 0 ||
                                    (uVar6 << (bVar4 & 0x1f) != 0 ||
                                    uVar7 >> 0x20 - (bVar4 & 0x1f) != 0)));
    }
    else {
      local_90[0] = 1;
      local_104 = 0;
      local_110 = 0;
      local_100 = 0;
    }
  }
  uVar9 = uVar9 & 0x80000000;
  uVar6 = local_f0 << 3 | local_ec >> 0x1d;
  uVar7 = local_ec << 3 | local_114 >> 0x1d;
  local_114 = local_114 * 8;
  uVar11 = local_30[3] << 3 | local_f0 >> 0x1d | 0x80000;
  if ((int)(param_9 ^ param_5) < 0) {
    local_b0[0] = local_114 - local_90[0];
    local_b0[1] = (uVar7 - local_104) - (uint)(local_114 < local_90[0]);
    uVar13 = (uint)(uVar7 < local_104 || uVar7 - local_104 < (uint)(local_114 < local_90[0]));
    local_b0[2] = (uVar6 - local_110) - uVar13;
    local_b0[3] = (uVar11 - local_100) - (uint)(uVar6 < local_110 || uVar6 - local_110 < uVar13);
    if ((uVar11 == local_100 && uVar7 == local_104) &&
        (uVar6 == local_110 && local_114 == local_90[0])) {
      param_9 = 0;
      uVar9 = 0;
      uVar11 = 0;
      uVar13 = 0;
      goto LAB_100294f6;
    }
    if (0x7ffff < local_b0[3]) goto joined_r0x100294e3;
    uVar6 = 0x1f;
    if (local_b0[2] != 0) {
      for (; local_b0[2] >> uVar6 == 0; uVar6 = uVar6 - 1) {
      }
    }
    uVar7 = 0x1f;
    if (local_b0[3] != 0) {
      for (; local_b0[3] >> uVar7 == 0; uVar7 = uVar7 - 1) {
      }
    }
    uVar6 = uVar6 ^ 0x1f | 0x20;
    if (local_b0[3] != 0) {
      uVar6 = uVar7 ^ 0x1f;
    }
    uVar7 = 0x1f;
    if (local_b0[0] != 0) {
      for (; local_b0[0] >> uVar7 == 0; uVar7 = uVar7 - 1) {
      }
    }
    uVar11 = 0x1f;
    if (local_b0[1] != 0) {
      for (; local_b0[1] >> uVar11 == 0; uVar11 = uVar11 - 1) {
      }
    }
    uVar7 = uVar7 ^ 0x1f | 0x20;
    if (local_b0[1] != 0) {
      uVar7 = uVar11 ^ 0x1f;
    }
    local_c0 = (undefined1  [16])0x0;
    uVar7 = uVar7 | 0x40;
    if (local_b0[2] != 0 || local_b0[3] != 0) {
      uVar7 = uVar6;
    }
    uVar7 = uVar7 - 0xc;
    iVar2 = (int)(char)-((byte)(uVar7 >> 3) & 0xc);
    uVar6 = *(uint *)((int)local_b0 + iVar2 + 8);
    bVar5 = (byte)uVar7;
    local_b0[3] = *(int *)((int)local_b0 + iVar2 + 0xc) << (bVar5 & 0x1f) |
                  uVar6 >> 0x20 - (bVar5 & 0x1f);
    uVar11 = *(uint *)((int)local_b0 + iVar2 + 4);
    local_e8 = local_e8 - uVar7;
    local_b0[2] = uVar6 << (bVar5 & 0x1f) | uVar11 >> 0x20 - (bVar5 & 0x1f);
    local_b0[1] = uVar11 << (bVar5 & 0x1f) |
                  *(uint *)((int)local_b0 + iVar2) >> 0x20 - (bVar5 & 0x1f);
    local_b0[0] = *(uint *)((int)local_b0 + iVar2) << (bVar5 & 0x1f);
  }
  else {
    local_b0[0] = local_114 + local_90[0];
    local_b0[1] = local_104 + uVar7 + (uint)CARRY4(local_114,local_90[0]);
    uVar7 = (uint)(CARRY4(local_104,uVar7) ||
                  CARRY4(local_104 + uVar7,(uint)CARRY4(local_114,local_90[0])));
    local_b0[2] = local_110 + uVar6 + uVar7;
    local_b0[3] = local_100 + uVar11 +
                  (uint)(CARRY4(local_110,uVar6) || CARRY4(local_110 + uVar6,uVar7));
    if ((local_b0[3] & 0x100000) != 0) {
      uVar6 = local_b0[1] * -0x80000000;
      local_b0[1] = local_b0[2] * -0x80000000 | local_b0[1] >> 1;
      local_b0[0] = local_b0[0] >> 1 | uVar6 | local_90[0] & 1;
      local_e8 = local_e8 + 1;
      local_b0[2] = local_b0[3] * -0x80000000 | local_b0[2] >> 1;
      local_b0[3] = local_b0[3] >> 1;
    }
joined_r0x100294e3:
    if (0x7ffe < (int)local_e8) {
      param_9 = uVar9 | 0x7fff0000;
      uVar9 = 0;
      uVar11 = 0;
      uVar13 = 0;
      goto LAB_100294f6;
    }
  }
  if ((int)local_e8 < 1) {
    local_e0[0] = local_b0[0];
    local_d0 = (undefined1  [16])0x0;
    bVar5 = 4 - (char)local_e8;
    local_e0[2] = local_b0[2];
    local_e0[1] = local_b0[1];
    local_e0[3] = local_b0[3];
    uVar13 = (uint)(bVar5 >> 3 & 0xc);
    uVar6 = *(uint *)((int)local_e0 + uVar13 + 0xc);
    uVar7 = *(uint *)((int)local_e0 + uVar13 + 8);
    uVar11 = *(uint *)((int)local_e0 + uVar13 + 4);
    param_9 = uVar6 >> (bVar5 & 0x1f) | uVar9;
    uVar9 = *(uint *)((int)local_e0 + uVar13) >> (bVar5 & 0x1f) | uVar11 << 0x20 - (bVar5 & 0x1f);
    uVar11 = uVar11 >> (bVar5 & 0x1f) | uVar7 << 0x20 - (bVar5 & 0x1f);
    uVar13 = uVar7 >> (bVar5 & 0x1f) | uVar6 << 0x20 - (bVar5 & 0x1f);
  }
  else {
    uVar11 = local_b0[3] << 0x1d | local_b0[2] >> 3;
    uVar7 = local_b0[2] << 0x1d | local_b0[1] >> 3;
    uVar13 = local_b0[1] << 0x1d | local_b0[0] >> 3;
    uVar6 = (uint)(4 < (local_b0[0] & 7));
    uVar8 = uVar6 + uVar13;
    uVar6 = (uint)CARRY4(uVar6,uVar13);
    uVar12 = uVar7 + uVar6;
    uVar6 = (uint)CARRY4(uVar7,uVar6);
    uVar14 = uVar11 + uVar6;
    uVar10 = (local_b0[0] & 7) == 4 & uVar8;
    uVar7 = (uint)CARRY4(uVar10,uVar8);
    uVar13 = (uint)CARRY4(uVar12,uVar7);
    param_9 = (local_e8 << 0x10 | local_b0[3] >> 3 & 0xffff | uVar9) + (uint)CARRY4(uVar11,uVar6) +
              (uint)CARRY4(uVar14,uVar13);
    uVar9 = uVar10 + uVar8;
    uVar11 = uVar12 + uVar7;
    uVar13 = uVar14 + uVar13;
  }
LAB_100294f6:
  *param_1 = uVar9;
  param_1[1] = uVar11;
  param_1[2] = uVar13;
  param_1[3] = param_9;
  return;
}

