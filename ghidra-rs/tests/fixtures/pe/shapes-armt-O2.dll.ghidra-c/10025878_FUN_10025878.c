
void FUN_10025878(uint *param_1,uint param_2,uint param_3,undefined4 param_4,undefined4 param_5,
                 uint param_6)

{
  byte bVar1;
  byte *pbVar2;
  byte bVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint local_128 [4];
  undefined4 local_118;
  undefined4 uStack_114;
  undefined4 local_110;
  undefined4 uStack_10c;
  undefined4 local_108;
  undefined4 uStack_104;
  undefined4 local_100;
  undefined4 uStack_fc;
  uint local_f8 [7];
  uint uStack_dc;
  undefined4 local_d8;
  undefined4 uStack_d4;
  undefined4 local_d0;
  undefined4 uStack_cc;
  uint local_c8;
  undefined4 uStack_c4;
  undefined4 uStack_c0;
  uint uStack_bc;
  undefined4 local_b8;
  undefined4 uStack_b4;
  undefined4 local_b0;
  undefined4 uStack_ac;
  uint local_a8;
  undefined4 uStack_a4;
  undefined4 uStack_a0;
  uint uStack_9c;
  undefined4 local_98;
  undefined4 uStack_94;
  undefined4 local_90;
  undefined4 uStack_8c;
  undefined4 local_88;
  undefined4 uStack_84;
  undefined4 local_80;
  undefined4 uStack_7c;
  uint local_78 [6];
  undefined4 uStack_60;
  uint uStack_5c;
  undefined4 local_58;
  undefined4 uStack_54;
  undefined4 local_50;
  undefined4 uStack_4c;
  undefined4 local_48;
  undefined4 uStack_44;
  undefined4 local_40;
  undefined4 uStack_3c;
  uint local_38 [5];
  
  uVar4 = 1;
  if ((param_2 != 0) &&
     (uVar4 = 1 << (0x20U - LZCOUNT(((param_2 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff,
     7 < uVar4)) {
    uVar4 = 8;
  }
  uVar9 = (param_2 & 0xffff) >> 3;
  if ((param_2 & 7) != 0) {
    uVar9 = uVar9 + 1;
  }
  uVar9 = (uVar9 + uVar4) - 1 & -uVar4;
  uVar4 = uVar9 & 0xffff;
  switch(uVar4 >> 2) {
  case 0:
    break;
  case 1:
    uVar4 = 0;
    if ((-1 < (int)param_6) && (uVar9 = (param_6 & 0x7fffffff) >> 0x10, 0x3ffe < uVar9)) {
      if (uVar9 - 0x401f < 0xffffffe0) {
        *param_1 = 0xffffffff;
        return;
      }
      uVar4 = 0x6f - (param_6 >> 0x10);
      local_f8[4] = param_3;
      local_f8[5] = param_4;
      local_f8[6] = param_5;
      uStack_dc = param_6 & 0xffff | 0x10000;
      uVar9 = (uVar4 & 0x7f) >> 5;
      local_d0 = 0;
      uStack_cc = 0;
      local_d8 = 0;
      uStack_d4 = 0;
      uVar4 = uVar4 & 0x1f;
      uVar4 = (local_128[uVar9 + 0x11] << 1) << (uVar4 ^ 0x1f) | local_128[uVar9 + 0x10] >> uVar4;
    }
    *param_1 = uVar4;
    break;
  case 2:
    uVar4 = 0;
    if ((int)param_6 < 0) {
      *param_1 = 0;
      param_1[1] = 0;
    }
    else {
      uVar9 = (param_6 & 0x7fffffff) >> 0x10;
      uVar13 = 0;
      if (0x3ffe < uVar9) {
        if (uVar9 - 0x403f < 0xffffffc0) {
          *param_1 = 0xffffffff;
          param_1[1] = 0xffffffff;
          return;
        }
        uVar4 = 0x6f - (param_6 >> 0x10);
        local_c8 = param_3;
        uStack_c4 = param_4;
        uStack_c0 = param_5;
        uStack_bc = param_6 & 0xffff | 0x10000;
        uVar9 = (uVar4 & 0x7f) >> 5;
        local_b0 = 0;
        uStack_ac = 0;
        uVar4 = uVar4 & 0x1f;
        local_b8 = 0;
        uStack_b4 = 0;
        uVar13 = (local_128[uVar9 + 0x1a] << 1) << (uVar4 ^ 0x1f) | local_128[uVar9 + 0x19] >> uVar4
        ;
        uVar4 = local_128[uVar9 + 0x18] >> uVar4 | (local_128[uVar9 + 0x19] << 1) << (uVar4 ^ 0x1f);
      }
      *param_1 = uVar4;
      param_1[1] = uVar13;
    }
    break;
  case 3:
    uVar4 = 0;
    if ((int)param_6 < 0) {
      uVar13 = 0;
      uVar9 = 0;
    }
    else {
      uVar7 = (param_6 & 0x7fffffff) >> 0x10;
      uVar13 = 0;
      uVar9 = 0;
      if (0x3ffe < uVar7) {
        if (uVar7 - 0x407f < 0xffffff80) {
          uVar4 = 0xffffffff;
          uVar13 = 0xffffffff;
          uVar9 = 0xffffffff;
        }
        else if (uVar7 < 0x406f) {
          uVar4 = 0x6f - (param_6 >> 0x10);
          local_a8 = param_3;
          uStack_a4 = param_4;
          uStack_a0 = param_5;
          uStack_9c = param_6 & 0xffff | 0x10000;
          uVar7 = (uVar4 & 0x7f) >> 5;
          local_90 = 0;
          uStack_8c = 0;
          uVar4 = uVar4 & 0x1f;
          local_98 = 0;
          uStack_94 = 0;
          uVar6 = uVar4 ^ 0x1f;
          uVar9 = local_128[uVar7 + 0x22] >> uVar4 | (local_128[uVar7 + 0x23] << 1) << uVar6;
          uVar13 = (local_128[uVar7 + 0x22] << 1) << uVar6 | local_128[uVar7 + 0x21] >> uVar4;
          uVar4 = local_128[uVar7 + 0x20] >> uVar4 | (local_128[uVar7 + 0x21] << 1) << uVar6;
        }
        else {
          local_78[0] = param_3;
          uVar7 = (param_6 >> 0x10) + 0x11;
          local_78[1] = param_4;
          local_78[2] = param_5;
          local_80 = 0;
          uStack_7c = 0;
          local_88 = 0;
          uStack_84 = 0;
          iVar5 = -(uVar7 >> 3 & 0xc);
          local_78[3] = param_6 & 0xffff;
          uVar7 = uVar7 & 0x1f;
          uVar4 = *(uint *)((int)local_128 + iVar5 + 0xb0);
          uVar13 = *(uint *)((int)local_128 + iVar5 + 0xb4);
          uVar9 = *(int *)((int)local_128 + iVar5 + 0xb8) << uVar7 | (uVar13 >> 1) >> (uVar7 ^ 0x1f)
          ;
          uVar13 = uVar13 << uVar7 | (uVar4 >> 1) >> (uVar7 ^ 0x1f);
          uVar4 = uVar4 << uVar7;
        }
      }
    }
    *param_1 = uVar4;
    param_1[1] = uVar13;
    param_1[2] = uVar9;
    break;
  case 4:
    uVar4 = 0;
    if ((int)param_6 < 0) {
      uVar13 = 0;
      uVar9 = 0;
      uVar7 = 0;
    }
    else {
      uVar6 = (param_6 & 0x7fffffff) >> 0x10;
      uVar13 = 0;
      uVar9 = 0;
      uVar7 = 0;
      if (0x3ffe < uVar6) {
        if (uVar6 - 0x407f < 0xffffff80) {
          uVar4 = 0xffffffff;
          uVar13 = 0xffffffff;
          uVar9 = 0xffffffff;
          uVar7 = 0xffffffff;
        }
        else {
          local_38[3] = param_6 & 0xffff | 0x10000;
          if (uVar6 < 0x406f) {
            uVar7 = 0x6f - (param_6 >> 0x10);
            local_78[4] = param_3;
            local_78[5] = param_4;
            uStack_60 = param_5;
            uStack_5c = local_38[3];
            uVar6 = (uVar7 & 0x7f) >> 5;
            local_50 = 0;
            uStack_4c = 0;
            local_58 = 0;
            uStack_54 = 0;
            uVar7 = uVar7 & 0x1f;
            uVar4 = uVar7 ^ 0x1f;
            uVar9 = local_128[uVar6 + 0x32] >> uVar7 | (local_128[uVar6 + 0x33] << 1) << uVar4;
            uVar13 = (local_128[uVar6 + 0x32] << 1) << uVar4 | local_128[uVar6 + 0x31] >> uVar7;
            uVar4 = (local_128[uVar6 + 0x31] << 1) << uVar4 | local_128[uVar6 + 0x30] >> uVar7;
            uVar7 = local_128[uVar6 + 0x33] >> uVar7;
          }
          else {
            local_38[0] = param_3;
            local_40 = 0;
            uStack_3c = 0;
            uVar6 = (param_6 >> 0x10) + 0x11;
            local_48 = 0;
            uStack_44 = 0;
            local_38[1] = param_4;
            local_38[2] = param_5;
            iVar5 = -(uVar6 >> 3 & 0xc);
            uVar6 = uVar6 & 0x1f;
            uVar9 = *(uint *)((int)local_128 + iVar5 + 0xf8);
            uVar4 = *(uint *)((int)local_128 + iVar5 + 0xf0);
            uVar8 = *(uint *)((int)local_128 + iVar5 + 0xf4);
            uVar13 = uVar6 ^ 0x1f;
            uVar7 = (uVar9 >> 1) >> uVar13 | *(int *)((int)local_128 + iVar5 + 0xfc) << uVar6;
            uVar9 = (uVar8 >> 1) >> uVar13 | uVar9 << uVar6;
            uVar13 = uVar8 << uVar6 | (uVar4 >> 1) >> uVar13;
            uVar4 = uVar4 << uVar6;
          }
        }
      }
    }
    *param_1 = uVar4;
    param_1[1] = uVar13;
    param_1[2] = uVar9;
    param_1[3] = uVar7;
    break;
  default:
    uVar13 = param_6 >> 0x10;
    if (((param_6 & 0x7fffffff) >> 0x10) - 1 < 0x7ffe) {
      uVar6 = uVar13 & 0x7fff;
      uVar7 = uVar6;
      if (uVar6 < 0x4070) {
        uVar7 = 0x406f;
      }
      uVar7 = uVar7 + 0x7fffbf91 & 0x7fffffff;
      if (0x406f < uVar6) {
        param_6 = param_6 & 0x8000ffff | 0x406f0000;
        uVar13 = param_6 >> 0x10;
      }
      if ((int)param_6 < 0) goto LAB_10025a56;
LAB_10025a08:
      uVar12 = 0;
      uVar11 = uVar13 & 0x7fff;
      uVar8 = 0;
      uVar10 = 0;
      uVar6 = 0;
      if (0x3ffe < uVar11) {
        if (uVar11 - 0x407f < 0xffffff80) {
          uVar12 = 0xffffffff;
          uVar6 = 0x1ffff;
          uVar8 = 0xffffffff;
          uVar10 = 0xffffffff;
        }
        else {
          local_f8[3] = param_6 & 0xffff | 0x10000;
          if (uVar11 < 0x406f) {
            local_128[0] = param_3;
            local_128[1] = param_4;
            local_110 = 0;
            uStack_10c = 0;
            local_118 = 0;
            uStack_114 = 0;
            local_128[2] = param_5;
            local_128[3] = local_f8[3];
            uVar6 = (0x6f - uVar13 & 0x7f) >> 5;
            uVar13 = 0x6f - uVar13 & 0x1f;
            uVar11 = uVar13 ^ 0x1f;
            uVar10 = local_128[uVar6 + 2] >> uVar13 | (local_128[uVar6 + 3] << 1) << uVar11;
            uVar8 = (local_128[uVar6 + 2] << 1) << uVar11 | local_128[uVar6 + 1] >> uVar13;
            uVar12 = local_128[uVar6] >> uVar13 | (local_128[uVar6 + 1] << 1) << uVar11;
            uVar6 = local_128[uVar6 + 3] >> uVar13;
          }
          else {
            local_f8[0] = param_3;
            local_100 = 0;
            uStack_fc = 0;
            local_108 = 0;
            uStack_104 = 0;
            local_f8[2] = param_5;
            local_f8[1] = param_4;
            iVar5 = -(uVar13 + 0x11 >> 3 & 0xc);
            uVar8 = uVar13 + 0x11 & 0x1f;
            uVar10 = *(uint *)((int)local_128 + iVar5 + 0x38);
            uVar14 = *(uint *)((int)local_128 + iVar5 + 0x30);
            uVar11 = *(uint *)((int)local_128 + iVar5 + 0x34);
            uVar13 = uVar8 ^ 0x1f;
            uVar6 = *(int *)((int)local_128 + iVar5 + 0x3c) << uVar8 | (uVar10 >> 1) >> uVar13;
            uVar10 = (uVar11 >> 1) >> uVar13 | uVar10 << uVar8;
            uVar12 = uVar14 << uVar8;
            uVar8 = uVar11 << uVar8 | (uVar14 >> 1) >> uVar13;
          }
        }
      }
    }
    else {
      uVar7 = 0;
      if (-1 < (int)param_6) goto LAB_10025a08;
LAB_10025a56:
      uVar12 = 0;
      uVar8 = 0;
      uVar10 = 0;
      uVar6 = 0;
    }
    if ((uVar9 & 0xffff) == 0) {
      param_1 = (uint *)0x1;
    }
    else {
      uVar9 = 0;
      do {
        *(undefined4 *)((int)param_1 + uVar9) = 0;
        uVar9 = uVar9 + 4;
      } while (uVar4 != uVar9);
    }
    uVar13 = uVar7 & 7;
    uVar9 = (uVar8 >> 1) >> (~uVar13 & 0x1f) | uVar10 << uVar13;
    uVar8 = uVar8 << uVar13 | (uVar12 >> 1) >> (uVar13 ^ 0x1f);
    uVar6 = (uVar6 & 0x1ffff) << uVar13;
    uVar4 = uVar6 | (uVar10 >> 1) >> (uVar13 ^ 0x1f);
    bVar1 = *(byte *)((int)param_1 + (uVar7 >> 3));
    pbVar2 = (byte *)((int)param_1 + (uVar7 >> 3));
    iVar5 = uVar12 << uVar13;
    bVar3 = (byte)(uVar6 >> 0x10);
    if ((~uVar7 & 7) != 0) {
      bVar3 = bVar3 | (byte)(-2 << uVar13) & pbVar2[0xe];
    }
    pbVar2[0xc] = (byte)uVar4;
    pbVar2[3] = (byte)((uint)iVar5 >> 0x18);
    pbVar2[2] = (byte)((uint)iVar5 >> 0x10);
    pbVar2[1] = (byte)((uint)iVar5 >> 8);
    pbVar2[8] = (byte)uVar9;
    *pbVar2 = bVar1 & ~(byte)(-1 << uVar13) | (byte)iVar5;
    pbVar2[0xe] = bVar3;
    pbVar2[7] = (byte)(uVar8 >> 0x18);
    pbVar2[6] = (byte)(uVar8 >> 0x10);
    pbVar2[5] = (byte)(uVar8 >> 8);
    pbVar2[0xb] = (byte)(uVar9 >> 0x18);
    pbVar2[4] = (byte)uVar8;
    pbVar2[10] = (byte)(uVar9 >> 0x10);
    pbVar2[9] = (byte)(uVar9 >> 8);
    pbVar2[0xd] = (byte)(uVar4 >> 8);
  }
  return;
}

