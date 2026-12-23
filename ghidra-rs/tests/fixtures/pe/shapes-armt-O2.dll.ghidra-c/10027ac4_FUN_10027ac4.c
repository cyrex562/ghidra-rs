
uint * FUN_10027ac4(uint *param_1,uint param_2,uint param_3,uint param_4,uint param_5)

{
  byte bVar1;
  ushort uVar2;
  uint uVar3;
  uint *puVar4;
  uint uVar5;
  uint uVar6;
  byte bVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  ushort *puVar13;
  uint uVar14;
  bool bVar15;
  bool bVar16;
  uint local_150 [18];
  undefined4 uStack_108;
  undefined4 local_104;
  undefined4 uStack_100;
  undefined4 local_fc;
  undefined4 uStack_f8;
  undefined4 local_f4;
  uint local_f0;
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
  undefined4 local_b0;
  undefined4 uStack_ac;
  undefined4 local_a8;
  undefined4 uStack_a4;
  uint local_a0 [6];
  undefined4 uStack_88;
  undefined4 local_84;
  undefined4 uStack_80;
  undefined4 local_7c;
  undefined4 uStack_78;
  undefined4 local_74;
  undefined4 local_70;
  undefined4 uStack_6c;
  undefined4 local_68;
  undefined4 uStack_64;
  uint local_60 [4];
  ushort local_50 [4];
  uint local_48;
  uint local_44;
  ushort local_40;
  uint local_38;
  uint uStack_34;
  ushort local_30 [6];
  
  uVar9 = 1;
  if ((param_2 != 0) &&
     (uVar9 = 1 << (0x20U - LZCOUNT(((param_2 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff,
     7 < uVar9)) {
    uVar9 = 8;
  }
  uVar8 = (param_2 & 0xffff) >> 3;
  local_50[0] = (ushort)param_5;
  if ((param_2 & 7) != 0) {
    uVar8 = uVar8 + 1;
  }
  uVar12 = (uVar8 + uVar9) - 1 & -uVar9;
  uVar9 = uVar12 & 0xffff;
  uVar8 = uVar9 >> 2;
  switch(uVar8) {
  case 0:
    break;
  case 1:
    if ((param_5 & 0x7fff) < 0x3fff) {
      *param_1 = 0;
    }
    else {
      uVar9 = (uint)(short)(ushort)param_5;
      if ((param_5 & 0x7fff) < 0x401e) {
        local_150[0x10] = param_3;
        local_150[0x11] = param_4;
        uStack_108 = 0;
        uVar12 = (0x3e - uVar9 & 0x7f) >> 5;
        local_f4 = 0;
        local_fc = 0;
        uStack_f8 = 0;
        uVar8 = 0x3e - uVar9 & 0x1f;
        local_104 = 0;
        uStack_100 = 0;
        uVar8 = (local_150[uVar12 + 0x11] << 1) << (uVar8 ^ 0x1f) |
                local_150[uVar12 + 0x10] >> uVar8;
        if (0x7fffffff < uVar9) {
          uVar8 = -uVar8;
        }
        *param_1 = uVar8;
      }
      else {
        *param_1 = (int)uVar9 >> 0xf ^ 0x7fffffff;
      }
    }
    break;
  case 2:
    if ((param_5 & 0x7fff) < 0x3fff) {
      *param_1 = 0;
      param_1[1] = 0;
    }
    else if ((param_5 & 0x7fff) < 0x403e) {
      local_f0 = param_3;
      uStack_ec = param_4;
      uStack_e8 = 0;
      uVar9 = 0x3e - (int)(short)(ushort)param_5;
      uVar8 = (uVar9 & 0x7f) >> 5;
      local_d4 = 0;
      local_dc = 0;
      uStack_d8 = 0;
      uVar9 = uVar9 & 0x1f;
      local_e4 = 0;
      uStack_e0 = 0;
      uVar12 = local_150[uVar8 + 0x18] >> uVar9 | (local_150[uVar8 + 0x19] << 1) << (uVar9 ^ 0x1f);
      uVar5 = local_150[uVar8 + 0x19] >> uVar9 | (local_150[uVar8 + 0x1a] << 1) << (uVar9 ^ 0x1f);
      uVar8 = -(uint)(uVar12 != 0) - uVar5;
      uVar9 = -uVar12;
      if ((uint)(int)(short)(ushort)param_5 < 0x80000000) {
        uVar8 = uVar5;
        uVar9 = uVar12;
      }
      *param_1 = uVar9;
      param_1[1] = uVar8;
    }
    else {
      uVar9 = (int)(short)(ushort)param_5 >> 0xf;
      *param_1 = ~uVar9;
      param_1[1] = uVar9 ^ 0x7fffffff;
    }
    break;
  case 3:
    uVar9 = param_5 & 0x7fff;
    if (uVar9 < 0x3fff) {
      uVar9 = 0;
      uVar8 = 0;
      uVar12 = 0;
    }
    else if (uVar9 < 0x407e) {
      if (uVar9 < 0x403e) {
        uVar12 = 0;
        local_d0 = param_3;
        uStack_cc = param_4;
        uStack_c8 = 0;
        uVar5 = (0x3e - uVar9 & 0x7f) >> 5;
        local_b4 = 0;
        local_bc = 0;
        uStack_b8 = 0;
        local_c4 = 0;
        uStack_c0 = 0;
        uVar9 = 0x3e - uVar9 & 0x1f;
        uVar8 = local_150[uVar5 + 0x21] >> uVar9 | (local_150[uVar5 + 0x22] << 1) << (uVar9 ^ 0x1f);
        uVar9 = (local_150[uVar5 + 0x21] << 1) << (uVar9 ^ 0x1f) | local_150[uVar5 + 0x20] >> uVar9;
      }
      else {
        local_a0[0] = param_3;
        local_a0[1] = param_4;
        local_a0[2] = 0;
        local_a0[3] = 0;
        iVar10 = -(uVar9 + 0x42 >> 3 & 0xc);
        local_a8 = 0;
        uStack_a4 = 0;
        local_b0 = 0;
        uStack_ac = 0;
        uVar5 = uVar9 + 0x42 & 0x1f;
        uVar9 = *(uint *)((int)local_150 + iVar10 + 0xb0);
        uVar8 = *(uint *)((int)local_150 + iVar10 + 0xb4);
        uVar12 = (uVar8 >> 1) >> (uVar5 ^ 0x1f) | *(int *)((int)local_150 + iVar10 + 0xb8) << uVar5;
        uVar8 = (uVar9 >> 1) >> (uVar5 ^ 0x1f) | uVar8 << uVar5;
        uVar9 = uVar9 << uVar5;
      }
      if (0x7fffffff < (uint)(int)(short)(ushort)param_5) {
        bVar16 = uVar9 == 0;
        uVar9 = -uVar9;
        uVar5 = -uVar8;
        uVar8 = -(uint)!bVar16 - uVar8;
        uVar12 = -(uint)(bVar16 <= uVar5) - uVar12;
      }
    }
    else {
      uVar9 = ~((int)(short)(ushort)param_5 >> 0xf);
      uVar8 = uVar9;
      uVar12 = uVar9;
    }
    *param_1 = uVar9;
    param_1[1] = uVar8;
    param_1[2] = uVar12;
    param_1 = param_1 + 3;
    break;
  case 4:
    uVar9 = param_5 & 0x7fff;
    if (uVar9 < 0x3fff) {
      uVar9 = 0;
      uVar6 = 0;
      uVar8 = 0;
      uVar12 = 0;
    }
    else if (uVar9 < 0x407e) {
      if (uVar9 < 0x403e) {
        uVar6 = 0;
        local_a0[4] = param_3;
        local_a0[5] = param_4;
        uStack_88 = 0;
        uVar5 = (0x3e - uVar9 & 0x7f) >> 5;
        local_74 = 0;
        local_7c = 0;
        uStack_78 = 0;
        local_84 = 0;
        uStack_80 = 0;
        uVar12 = 0x3e - uVar9 & 0x1f;
        uVar14 = uVar12 ^ 0x1f;
        uVar9 = local_150[uVar5 + 0x30] >> uVar12 | (local_150[uVar5 + 0x31] << 1) << uVar14;
        uVar8 = local_150[uVar5 + 0x31] >> uVar12 | (local_150[uVar5 + 0x32] << 1) << uVar14;
        uVar12 = (local_150[uVar5 + 0x32] >> uVar12 | (local_150[uVar5 + 0x33] << 1) << uVar14) &
                 0xffff;
      }
      else {
        local_60[0] = param_3;
        local_60[1] = param_4;
        local_60[2] = 0;
        local_60[3] = 0;
        local_68 = 0;
        uStack_64 = 0;
        iVar10 = -(uVar9 + 0x42 >> 3 & 0xc);
        local_70 = 0;
        uStack_6c = 0;
        uVar5 = uVar9 + 0x42 & 0x1f;
        uVar12 = *(uint *)((int)local_150 + iVar10 + 0xf8);
        uVar9 = *(uint *)((int)local_150 + iVar10 + 0xf0);
        uVar14 = *(uint *)((int)local_150 + iVar10 + 0xf4);
        uVar8 = uVar5 ^ 0x1f;
        uVar6 = (uVar12 >> 1) >> uVar8 | *(int *)((int)local_150 + iVar10 + 0xfc) << uVar5;
        uVar12 = uVar12 << uVar5 | (uVar14 >> 1) >> uVar8;
        uVar8 = uVar14 << uVar5 | (uVar9 >> 1) >> uVar8;
        uVar9 = uVar9 << uVar5;
      }
      if (0x7fffffff < (uint)(int)(short)(ushort)param_5) {
        bVar15 = uVar9 == 0;
        uVar9 = -uVar9;
        bVar16 = -uVar8 < (uint)bVar15;
        uVar8 = -(uint)!bVar15 - uVar8;
        uVar5 = -uVar12;
        uVar12 = -(uint)!bVar16 - uVar12;
        uVar6 = -(uint)(bVar16 <= uVar5) - uVar6;
      }
    }
    else {
      uVar6 = (int)(short)(ushort)param_5 >> 0xf ^ 0x7fffffff;
      uVar9 = ~((int)(short)(ushort)param_5 >> 0xf);
      uVar8 = uVar9;
      uVar12 = uVar9;
    }
    *param_1 = uVar9;
    param_1[1] = uVar8;
    param_1[2] = uVar12;
    param_1[3] = uVar6;
    param_1 = param_1 + 4;
    break;
  default:
    uVar5 = param_5 & 0x7fff;
    local_40 = (ushort)param_5;
    if (uVar5 == 0x7fff) {
      iVar10 = 0;
LAB_10027c72:
      local_48 = param_3;
      local_44 = param_4;
    }
    else {
      if (uVar5 != 0) {
        local_40 = (ushort)param_5 & 0x8000 | 0x3ffe;
        iVar10 = uVar5 - 0x3ffe;
        goto LAB_10027c72;
      }
      if (param_3 == 0 && param_4 == 0) {
        iVar10 = 0;
        local_48 = 0;
        local_44 = 0;
      }
      else {
        iVar10 = LZCOUNT(param_3) + 0x20;
        if (param_4 != 0) {
          iVar10 = LZCOUNT(param_4);
        }
        local_48 = param_3 << iVar10;
        local_44 = param_3 >> (0x20U - iVar10 & 0xff) | param_4 << iVar10;
        if (-1 < (int)(iVar10 - 0x20U)) {
          local_44 = param_3 << (iVar10 - 0x20U & 0xff);
          local_48 = 0;
        }
        iVar10 = -0x3ffd - iVar10;
        local_40 = (ushort)param_5 & 0x8000 | 0x3ffe;
      }
    }
    uVar5 = 0x40;
    if (iVar10 == uVar9 * 8) {
      uVar5 = 0x41;
    }
    uVar9 = iVar10 - uVar5;
    if ((int)uVar9 < 1) {
      puVar13 = local_50;
      local_38 = param_3;
      uStack_34 = param_4;
    }
    else {
      puVar13 = local_30;
      FUN_100090f4(&local_38,&local_48,uVar5);
    }
    uVar2 = *puVar13;
    uVar9 = uVar9 & ~((int)uVar9 >> 0x1f);
    uVar5 = uVar2 & 0x7fff;
    if (uVar5 < 0x3fff) {
      uVar6 = 0;
      uVar5 = 0;
      uVar14 = 0;
    }
    else if (uVar5 < 0x407e) {
      if (uVar5 < 0x403e) {
        uVar6 = 0;
        local_150[0] = local_38;
        local_150[1] = uStack_34;
        local_150[2] = 0;
        uVar3 = (0x3e - uVar5 & 0x7f) >> 5;
        local_150[7] = 0;
        uVar5 = 0x3e - uVar5 & 0x1f;
        local_150[5] = 0;
        local_150[6] = 0;
        local_150[3] = 0;
        local_150[4] = 0;
        uVar14 = local_150[uVar3 + 1] >> uVar5 | (local_150[uVar3 + 2] << 1) << (uVar5 ^ 0x1f);
        uVar5 = local_150[uVar3] >> uVar5 | (local_150[uVar3 + 1] << 1) << (uVar5 ^ 0x1f);
      }
      else {
        local_150[0xc] = local_38;
        local_150[0xd] = uStack_34;
        local_150[0xe] = 0;
        local_150[0xf] = 0;
        local_150[10] = 0;
        local_150[0xb] = 0;
        local_150[8] = 0;
        local_150[9] = 0;
        uVar6 = uVar5 + 0x42 & 0x1f;
        iVar10 = -(uVar5 + 0x42 >> 3 & 0xc);
        uVar5 = *(uint *)((int)local_150 + iVar10 + 0x30);
        uVar3 = *(uint *)((int)local_150 + iVar10 + 0x34);
        uVar14 = uVar3 << uVar6 | (uVar5 >> 1) >> (uVar6 ^ 0x1f);
        uVar5 = uVar5 << uVar6;
        uVar6 = ((uVar3 >> 1) >> (uVar6 ^ 0x1f) | *(int *)((int)local_150 + iVar10 + 0x38) << uVar6)
                & 1;
      }
      if (0x7fffffff < (uint)(int)(short)uVar2) {
        bVar16 = uVar5 == 0;
        uVar5 = -uVar5;
        uVar3 = -uVar14;
        uVar14 = -(uint)!bVar16 - uVar14;
        uVar6 = -(uint)(bVar16 <= uVar3) - uVar6 & 1;
      }
    }
    else {
      uVar6 = ~((int)(short)uVar2 >> 0xf);
      uVar5 = uVar6;
      uVar14 = uVar6;
    }
    uVar11 = uVar9 >> 5;
    uVar3 = -(uVar6 & 1);
    if (uVar11 != 0) {
      iVar10 = uVar11 << 2;
      puVar4 = param_1;
      do {
        *puVar4 = 0;
        iVar10 = iVar10 + -4;
        puVar4 = puVar4 + 1;
      } while (iVar10 != 0);
    }
    param_1[uVar11] = uVar3 << (uVar9 & 0x1f);
    if (uVar8 != uVar11 + 1) {
      iVar10 = uVar8 * 4 + uVar11 * -4 + -4;
      puVar4 = param_1 + uVar11 + 1;
      do {
        *puVar4 = uVar3;
        iVar10 = iVar10 + -4;
        puVar4 = puVar4 + 1;
      } while (iVar10 != 0);
    }
    uVar8 = uVar9 & 7;
    if ((uVar12 & 0xffff) == 0) {
      param_1 = (uint *)0x1;
    }
    bVar1 = *(byte *)((int)param_1 + (uVar9 >> 3));
    uVar12 = uVar14 << uVar8 | (uVar5 >> 1) >> (uVar8 ^ 0x1f);
    param_1 = (uint *)((int)param_1 + (uVar9 >> 3));
    bVar7 = (byte)((uVar6 & 1) << uVar8) | (byte)((uVar14 >> 1) >> (~uVar8 & 0x1f));
    iVar10 = uVar5 << uVar8;
    if ((~uVar9 & 7) != 0) {
      bVar7 = bVar7 | (byte)param_1[2] & (byte)(-2 << uVar8);
    }
    *(byte *)(param_1 + 2) = bVar7;
    *(byte *)((int)param_1 + 3) = (byte)((uint)iVar10 >> 0x18);
    *(byte *)((int)param_1 + 2) = (byte)((uint)iVar10 >> 0x10);
    *(byte *)((int)param_1 + 1) = (byte)((uint)iVar10 >> 8);
    *(byte *)(param_1 + 1) = (byte)uVar12;
    *(byte *)param_1 = bVar1 & ~(byte)(-1 << uVar8) | (byte)iVar10;
    *(byte *)((int)param_1 + 7) = (byte)(uVar12 >> 0x18);
    *(byte *)((int)param_1 + 6) = (byte)(uVar12 >> 0x10);
    *(byte *)((int)param_1 + 5) = (byte)(uVar12 >> 8);
  }
  return param_1;
}

