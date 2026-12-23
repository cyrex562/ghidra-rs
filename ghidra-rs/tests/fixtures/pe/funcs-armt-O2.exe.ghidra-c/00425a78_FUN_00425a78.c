
void FUN_00425a78(uint *param_1,uint param_2,uint param_3,uint param_4,uint param_5)

{
  byte bVar1;
  int iVar2;
  uint *puVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  byte bVar9;
  uint uVar10;
  uint uVar11;
  uint local_110 [9];
  uint uStack_ec;
  undefined4 uStack_e8;
  undefined4 local_e4;
  undefined4 uStack_e0;
  undefined4 local_dc;
  undefined4 uStack_d8;
  undefined4 local_d4;
  uint local_d0;
  uint uStack_cc;
  undefined4 uStack_c8;
  undefined4 local_c4;
  undefined4 uStack_c0;
  undefined4 local_bc;
  undefined4 uStack_b8;
  undefined4 local_b4;
  uint local_b0;
  uint uStack_ac;
  undefined4 local_a8;
  undefined4 uStack_a4;
  undefined4 local_a0;
  undefined4 uStack_9c;
  undefined4 local_98;
  undefined4 uStack_94;
  undefined4 local_90;
  undefined4 uStack_8c;
  undefined4 local_88;
  undefined4 uStack_84;
  uint local_80 [6];
  undefined4 local_68;
  undefined4 uStack_64;
  undefined4 local_60;
  undefined4 uStack_5c;
  undefined4 local_58;
  undefined4 uStack_54;
  undefined4 local_50;
  undefined4 uStack_4c;
  undefined4 local_48;
  undefined4 uStack_44;
  uint local_40 [4];
  ushort local_30;
  undefined2 uStack_2e;
  ushort local_28;
  
  uVar8 = 1;
  if ((param_2 != 0) &&
     (uVar8 = 1 << (0x20U - LZCOUNT(((param_2 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff,
     7 < uVar8)) {
    uVar8 = 8;
  }
  uVar10 = (param_2 & 0xffff) >> 3;
  local_28 = (ushort)param_5;
  _local_30 = CONCAT22(uStack_2e,local_28);
  if ((param_2 & 7) != 0) {
    uVar10 = uVar10 + 1;
  }
  uVar10 = (uVar10 + uVar8) - 1 & -uVar8;
  uVar8 = uVar10 & 0xffff;
  switch(uVar8 >> 2) {
  case 0:
    break;
  case 1:
    uVar8 = 0;
    if ((-1 < (short)local_28) && (0x3ffe < (param_5 & 0x7fff))) {
      if (0x401e < (param_5 & 0x7fff)) {
        *param_1 = 0xffffffff;
        return;
      }
      uVar8 = 0x3e - (int)(short)local_28;
      local_110[8] = param_3;
      uStack_ec = param_4;
      uStack_e8 = 0;
      uVar10 = (uVar8 & 0x7f) >> 5;
      local_d4 = 0;
      local_dc = 0;
      uStack_d8 = 0;
      uVar8 = uVar8 & 0x1f;
      local_e4 = 0;
      uStack_e0 = 0;
      uVar8 = local_110[uVar10 + 8] >> uVar8 | (local_110[uVar10 + 9] << 1) << (uVar8 ^ 0x1f);
    }
    *param_1 = uVar8;
    break;
  case 2:
    uVar8 = 0;
    if ((short)local_28 < 0) {
      *param_1 = 0;
      param_1[1] = 0;
    }
    else {
      uVar10 = (int)(short)local_28 & 0x7fff;
      uVar5 = 0;
      if (0x3ffe < uVar10) {
        if (0x3f < uVar10 - 0x3fff) {
          *param_1 = 0xffffffff;
          param_1[1] = 0xffffffff;
          return;
        }
        if (uVar10 - 0x3fff == 0x3f) {
          *param_1 = param_3;
          param_1[1] = param_4;
          return;
        }
        local_d0 = param_3;
        uStack_cc = param_4;
        uStack_c8 = 0;
        uVar6 = (0x3e - uVar10 & 0x7f) >> 5;
        local_b4 = 0;
        local_bc = 0;
        uStack_b8 = 0;
        uVar8 = 0x3e - uVar10 & 0x1f;
        local_c4 = 0;
        uStack_c0 = 0;
        uVar5 = local_110[uVar6 + 0x11] >> uVar8 | (local_110[uVar6 + 0x12] << 1) << (uVar8 ^ 0x1f);
        uVar8 = local_110[uVar6 + 0x10] >> uVar8 | (local_110[uVar6 + 0x11] << 1) << (uVar8 ^ 0x1f);
      }
      *param_1 = uVar8;
      param_1[1] = uVar5;
    }
    break;
  case 3:
    uVar8 = 0;
    if ((short)local_28 < 0) {
      uVar5 = 0;
      uVar10 = 0;
    }
    else {
      uVar6 = (int)(short)local_28 & 0x7fff;
      uVar5 = 0;
      uVar10 = 0;
      if (0x3ffe < uVar6) {
        if (uVar6 < 0x407f) {
          if (uVar6 < 0x403e) {
            local_b0 = param_3;
            uStack_ac = param_4;
            uVar10 = 0;
            uVar7 = (0x3e - uVar6 & 0x7f) >> 5;
            local_98 = 0;
            uStack_94 = 0;
            local_a0 = 0;
            uStack_9c = 0;
            uVar8 = 0x3e - uVar6 & 0x1f;
            local_a8 = 0;
            uStack_a4 = 0;
            uVar5 = (local_110[uVar7 + 0x1a] << 1) << (uVar8 ^ 0x1f) |
                    local_110[uVar7 + 0x19] >> uVar8;
            uVar8 = local_110[uVar7 + 0x18] >> uVar8 |
                    (local_110[uVar7 + 0x19] << 1) << (uVar8 ^ 0x1f);
          }
          else {
            local_80[0] = param_3;
            local_80[1] = param_4;
            local_80[2] = 0;
            local_80[3] = 0;
            local_88 = 0;
            uStack_84 = 0;
            local_90 = 0;
            uStack_8c = 0;
            uVar7 = uVar6 + 0x42 & 0x1f;
            iVar2 = -(uVar6 + 0x42 >> 3 & 0xc);
            uVar5 = *(uint *)((int)local_110 + iVar2 + 0x90);
            uVar6 = *(uint *)((int)local_110 + iVar2 + 0x94);
            uVar8 = uVar5 << uVar7;
            uVar10 = *(int *)((int)local_110 + iVar2 + 0x98) << uVar7 |
                     (uVar6 >> 1) >> (uVar7 ^ 0x1f);
            uVar5 = uVar6 << uVar7 | (uVar5 >> 1) >> (uVar7 ^ 0x1f);
          }
        }
        else {
          uVar8 = 0xffffffff;
          uVar5 = 0xffffffff;
          uVar10 = 0xffffffff;
        }
      }
    }
    *param_1 = uVar8;
    param_1[1] = uVar5;
    param_1[2] = uVar10;
    break;
  case 4:
    uVar8 = 0;
    if ((short)local_28 < 0) {
      uVar5 = 0;
      uVar10 = 0;
      uVar6 = 0;
    }
    else {
      uVar7 = (int)(short)local_28 & 0x7fff;
      uVar5 = 0;
      uVar10 = 0;
      uVar6 = 0;
      if (0x3ffe < uVar7) {
        if (uVar7 < 0x407f) {
          if (uVar7 < 0x403e) {
            local_80[4] = param_3;
            local_80[5] = param_4;
            uVar10 = 0;
            uVar6 = (0x3e - uVar7 & 0x7f) >> 5;
            local_58 = 0;
            uStack_54 = 0;
            local_60 = 0;
            uStack_5c = 0;
            uVar8 = 0x3e - uVar7 & 0x1f;
            local_68 = 0;
            uStack_64 = 0;
            uVar5 = (local_110[uVar6 + 0x2a] << 1) << (uVar8 ^ 0x1f) |
                    local_110[uVar6 + 0x29] >> uVar8;
            uVar8 = local_110[uVar6 + 0x28] >> uVar8 |
                    (local_110[uVar6 + 0x29] << 1) << (uVar8 ^ 0x1f);
            uVar6 = 0;
          }
          else {
            local_40[0] = param_3;
            local_40[1] = param_4;
            local_40[2] = 0;
            local_40[3] = 0;
            local_48 = 0;
            uStack_44 = 0;
            local_50 = 0;
            uStack_4c = 0;
            uVar4 = uVar7 + 0x42 & 0x1f;
            iVar2 = -(uVar7 + 0x42 >> 3 & 0xc);
            uVar8 = *(uint *)((int)local_110 + iVar2 + 0xd8);
            uVar7 = *(uint *)((int)local_110 + iVar2 + 0xd0);
            uVar11 = *(uint *)((int)local_110 + iVar2 + 0xd4);
            uVar5 = uVar4 ^ 0x1f;
            uVar6 = *(int *)((int)local_110 + iVar2 + 0xdc) << uVar4 | (uVar8 >> 1) >> uVar5;
            uVar10 = uVar8 << uVar4 | (uVar11 >> 1) >> uVar5;
            uVar8 = uVar7 << uVar4;
            uVar5 = uVar11 << uVar4 | (uVar7 >> 1) >> uVar5;
          }
        }
        else {
          uVar8 = 0xffffffff;
          uVar5 = 0xffffffff;
          uVar10 = 0xffffffff;
          uVar6 = 0xffffffff;
        }
      }
    }
    *param_1 = uVar8;
    param_1[1] = uVar5;
    param_1[2] = uVar10;
    param_1[3] = uVar6;
    break;
  default:
    uVar5 = param_5 & 0x7fff;
    if (uVar5 - 1 < 0x7ffe) {
      uVar6 = uVar5;
      if (uVar5 < 0x403f) {
        uVar6 = 0x403e;
      }
      uVar6 = uVar6 + 0x7fffbfc2 & 0x7fffffff;
      if (0x403e < uVar5) {
        local_28 = local_28 & 0x8000 | 0x403e;
        goto joined_r0x00425c0a;
      }
      uVar5 = (uint)(short)local_28;
      if ((int)uVar5 < 0) goto LAB_00425d56;
LAB_00425c0e:
      uVar5 = uVar5 & 0x7fff;
      uVar7 = 0;
      uVar4 = 0;
      if (0x3ffe < uVar5) {
        if (uVar5 - 0x3fff < 0x40) {
          uVar7 = param_4;
          uVar4 = param_3;
          if (uVar5 - 0x3fff != 0x3f) {
            local_110[0] = param_3;
            local_110[1] = param_4;
            local_110[2] = 0;
            local_110[7] = 0;
            uVar4 = (0x3e - uVar5 & 0x7f) >> 5;
            local_110[5] = 0;
            local_110[6] = 0;
            local_110[3] = 0;
            local_110[4] = 0;
            uVar5 = 0x3e - uVar5 & 0x1f;
            uVar7 = (local_110[uVar4 + 2] << 1) << (uVar5 ^ 0x1f) | local_110[uVar4 + 1] >> uVar5;
            uVar4 = local_110[uVar4] >> uVar5 | (local_110[uVar4 + 1] << 1) << (uVar5 ^ 0x1f);
          }
        }
        else {
          uVar7 = 0xffffffff;
          uVar4 = 0xffffffff;
        }
      }
    }
    else {
      uVar6 = 0;
joined_r0x00425c0a:
      uVar5 = (uint)(short)local_28;
      if (-1 < (int)uVar5) goto LAB_00425c0e;
LAB_00425d56:
      uVar7 = 0;
      uVar4 = 0;
    }
    if ((uVar10 & 0xffff) == 0) {
      param_1 = (uint *)0x1;
    }
    else {
      uVar10 = 0;
      do {
        *(undefined4 *)((int)param_1 + uVar10) = 0;
        uVar10 = uVar10 + 4;
      } while (uVar8 != uVar10);
    }
    puVar3 = (uint *)((int)param_1 + (uVar6 >> 3));
    bVar1 = *(byte *)((int)param_1 + (uVar6 >> 3));
    uVar6 = uVar6 & 7;
    if (uVar6 != 0) {
      uVar8 = -uVar6 & 0x3f;
      bVar9 = (byte)(uVar4 >> uVar8) | (byte)(uVar7 << (0x20 - uVar8 & 0xff));
      if (-1 < (int)(uVar8 - 0x20)) {
        bVar9 = (byte)(uVar7 >> (uVar8 - 0x20 & 0xff));
      }
      *(byte *)(puVar3 + 2) = bVar9 | (byte)puVar3[2] & (byte)(-1 << uVar6);
    }
    *puVar3 = (uint)bVar1 & ~(-1 << uVar6) | uVar4 << uVar6;
    puVar3[1] = uVar7 << uVar6 | (uVar4 >> 1) >> (uVar6 ^ 0x1f);
  }
  return;
}

