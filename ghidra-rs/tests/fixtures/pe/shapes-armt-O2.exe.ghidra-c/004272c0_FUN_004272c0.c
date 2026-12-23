
void FUN_004272c0(uint *param_1,uint param_2,uint param_3,uint param_4,uint param_5,uint param_6)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint *puVar6;
  uint uVar7;
  int iVar8;
  byte bVar9;
  ushort uVar10;
  byte *pbVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  bool bVar16;
  bool bVar17;
  uint local_174;
  uint local_170;
  uint local_168 [4];
  undefined4 local_158;
  undefined4 uStack_154;
  undefined4 local_150;
  undefined4 uStack_14c;
  undefined4 local_148;
  undefined4 uStack_144;
  undefined4 local_140;
  undefined4 uStack_13c;
  uint local_138 [15];
  uint local_fc;
  undefined4 uStack_f8;
  undefined4 local_f4;
  undefined4 uStack_f0;
  undefined4 local_ec;
  uint local_e8;
  uint uStack_e4;
  uint uStack_e0;
  uint local_dc;
  undefined4 uStack_d8;
  undefined4 local_d4;
  undefined4 uStack_d0;
  undefined4 local_cc;
  uint local_c8;
  uint uStack_c4;
  uint uStack_c0;
  uint local_bc;
  undefined4 uStack_b8;
  undefined4 local_b4;
  undefined4 uStack_b0;
  undefined4 local_ac;
  undefined4 local_a8;
  undefined4 uStack_a4;
  undefined4 local_a0;
  undefined4 uStack_9c;
  uint local_98 [6];
  uint uStack_80;
  uint local_7c;
  undefined4 uStack_78;
  undefined4 local_74;
  undefined4 uStack_70;
  undefined4 local_6c;
  undefined4 local_68;
  undefined4 uStack_64;
  undefined4 local_60;
  undefined4 uStack_5c;
  uint local_58 [7];
  uint uStack_3c;
  uint local_38;
  uint local_34;
  uint local_30;
  uint uStack_2c;
  
  uVar2 = 1;
  if ((param_2 != 0) &&
     (uVar2 = 1 << (0x20U - LZCOUNT(((param_2 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff,
     7 < uVar2)) {
    uVar2 = 8;
  }
  uVar7 = (param_2 & 0xffff) >> 3;
  if ((param_2 & 7) != 0) {
    uVar7 = uVar7 + 1;
  }
  uVar13 = (uVar7 + uVar2) - 1 & -uVar2;
  uVar2 = uVar13 & 0xffff;
  uVar7 = uVar2 >> 2;
  if (uVar7 < 5) {
    uVar2 = (int)param_6 >> 0x1f;
    switch(uVar7) {
    case 1:
      uVar7 = (param_6 & 0x7fffffff) >> 0x10;
      if (uVar7 < 0x3fff) {
        uVar2 = 0;
      }
      else if (uVar7 - 0x401e < 0xffffffe0 || uVar7 == 0x3ffe) {
        uVar2 = uVar2 ^ 0x7fffffff;
      }
      else {
        local_fc = param_6 & 0xffff | 0x10000;
        uStack_f8 = 0;
        uVar2 = 0x6f - (param_6 >> 0x10);
        local_ec = 0;
        local_138[0xc] = param_3;
        local_138[0xd] = param_4;
        local_138[0xe] = param_5;
        uVar7 = (uVar2 & 0x7f) >> 5;
        local_f4 = 0;
        uStack_f0 = 0;
        uVar2 = uVar2 & 0x1f;
        uVar2 = (local_168[uVar7 + 0x19] << 1) << (uVar2 ^ 0x1f) | local_168[uVar7 + 0x18] >> uVar2;
        if (0x7fffffff < param_6) {
          uVar2 = -uVar2;
        }
      }
      *param_1 = uVar2;
      break;
    case 2:
      uVar7 = (param_6 & 0x7fffffff) >> 0x10;
      if (uVar7 < 0x3fff) {
        uVar7 = 0;
        uVar2 = 0;
      }
      else if (uVar7 - 0x403e < 0xffffffc0 || uVar7 == 0x3ffe) {
        uVar7 = ~uVar2;
        uVar2 = uVar2 ^ 0x7fffffff;
      }
      else {
        local_dc = param_6 & 0xffff | 0x10000;
        uStack_d8 = 0;
        uVar2 = 0x6f - (param_6 >> 0x10);
        local_cc = 0;
        local_e8 = param_3;
        uStack_e4 = param_4;
        uStack_e0 = param_5;
        uVar7 = (uVar2 & 0x7f) >> 5;
        local_d4 = 0;
        uStack_d0 = 0;
        uVar2 = uVar2 & 0x1f;
        uVar3 = local_168[uVar7 + 0x20] >> uVar2 | (local_168[uVar7 + 0x21] << 1) << (uVar2 ^ 0x1f);
        uVar13 = local_168[uVar7 + 0x21] >> uVar2 | (local_168[uVar7 + 0x22] << 1) << (uVar2 ^ 0x1f)
        ;
        uVar7 = -uVar3;
        uVar2 = -(uint)(uVar3 != 0) - uVar13;
        if (param_6 < 0x80000000) {
          uVar7 = uVar3;
          uVar2 = uVar13;
        }
      }
      *param_1 = uVar7;
      param_1[1] = uVar2;
      break;
    case 3:
      uVar7 = (param_6 & 0x7fffffff) >> 0x10;
      if (uVar7 < 0x3fff) {
        uVar2 = 0;
        uVar7 = 0;
        uVar13 = 0;
      }
      else if (uVar7 - 0x407e < 0xffffff80 || uVar7 == 0x3ffe) {
        uVar2 = ~uVar2;
        uVar7 = uVar2;
        uVar13 = uVar2;
      }
      else {
        if (uVar7 < 0x406f) {
          uVar7 = 0x6f - (param_6 >> 0x10);
          local_bc = param_6 & 0xffff | 0x10000;
          uStack_b8 = 0;
          uVar3 = (uVar7 & 0x7f) >> 5;
          local_c8 = param_3;
          uStack_c4 = param_4;
          uStack_c0 = param_5;
          local_ac = 0;
          uVar7 = uVar7 & 0x1f;
          local_b4 = 0;
          uStack_b0 = 0;
          uVar14 = uVar7 ^ 0x1f;
          uVar2 = (local_168[uVar3 + 0x2b] << 1) << uVar14 | local_168[uVar3 + 0x2a] >> uVar7;
          uVar13 = local_168[uVar3 + 0x29] >> uVar7 | (local_168[uVar3 + 0x2a] << 1) << uVar14;
          uVar7 = (local_168[uVar3 + 0x29] << 1) << uVar14 | local_168[uVar3 + 0x28] >> uVar7;
        }
        else {
          local_98[0] = param_3;
          uVar3 = (param_6 >> 0x10) + 0x11;
          local_98[3] = param_6 & 0xffff;
          local_a0 = 0;
          uStack_9c = 0;
          local_a8 = 0;
          uStack_a4 = 0;
          local_98[1] = param_4;
          local_98[2] = param_5;
          iVar8 = -(uVar3 >> 3 & 0xc);
          uVar3 = uVar3 & 0x1f;
          uVar7 = *(uint *)((int)local_168 + iVar8 + 0xd0);
          uVar13 = *(uint *)((int)local_168 + iVar8 + 0xd4);
          uVar2 = *(int *)((int)local_168 + iVar8 + 0xd8) << uVar3 | (uVar13 >> 1) >> (uVar3 ^ 0x1f)
          ;
          uVar13 = uVar13 << uVar3 | (uVar7 >> 1) >> (uVar3 ^ 0x1f);
          uVar7 = uVar7 << uVar3;
        }
        if (0x7fffffff < param_6) {
          bVar16 = uVar7 == 0;
          uVar7 = -uVar7;
          uVar3 = -uVar13;
          uVar13 = -(uint)!bVar16 - uVar13;
          uVar2 = -(uint)(bVar16 <= uVar3) - uVar2;
        }
      }
      *param_1 = uVar7;
      param_1[1] = uVar13;
      param_1[2] = uVar2;
      break;
    case 4:
      uVar7 = (param_6 & 0x7fffffff) >> 0x10;
      if (uVar7 < 0x3fff) {
        uVar3 = 0;
        uVar2 = 0;
        uVar7 = 0;
        uVar13 = 0;
      }
      else if (uVar7 - 0x407e < 0xffffff80 || uVar7 == 0x3ffe) {
        uVar3 = ~uVar2;
        uVar2 = uVar2 ^ 0x7fffffff;
        uVar7 = uVar3;
        uVar13 = uVar3;
      }
      else {
        local_58[3] = param_6 & 0xffff | 0x10000;
        if (uVar7 < 0x406f) {
          local_7c = local_58[3];
          uStack_78 = 0;
          uVar2 = 0x6f - (param_6 >> 0x10);
          local_98[4] = param_3;
          local_98[5] = param_4;
          uStack_80 = param_5;
          uVar14 = (uVar2 & 0x7f) >> 5;
          local_6c = 0;
          uVar2 = uVar2 & 0x1f;
          local_74 = 0;
          uStack_70 = 0;
          uVar7 = uVar2 ^ 0x1f;
          uVar3 = (local_168[uVar14 + 0x3b] << 1) << uVar7 | local_168[uVar14 + 0x3a] >> uVar2;
          uVar13 = (local_168[uVar14 + 0x3a] << 1) << uVar7 | local_168[uVar14 + 0x39] >> uVar2;
          uVar7 = (local_168[uVar14 + 0x39] << 1) << uVar7 | local_168[uVar14 + 0x38] >> uVar2;
          uVar2 = local_168[uVar14 + 0x3b] >> uVar2;
        }
        else {
          local_58[0] = param_3;
          uVar13 = (param_6 >> 0x10) + 0x11;
          local_60 = 0;
          uStack_5c = 0;
          local_68 = 0;
          uStack_64 = 0;
          local_58[1] = param_4;
          local_58[2] = param_5;
          iVar8 = -(uVar13 >> 3 & 0xc);
          uVar14 = *(uint *)((int)local_168 + iVar8 + 0x110);
          uVar5 = *(uint *)((int)local_168 + iVar8 + 0x114);
          uVar13 = uVar13 & 0x1f;
          uVar7 = *(uint *)((int)local_168 + iVar8 + 0x118);
          uVar4 = uVar13 ^ 0x1f;
          uVar2 = *(int *)((int)local_168 + iVar8 + 0x11c) << uVar13 | (uVar7 >> 1) >> uVar4;
          uVar3 = uVar7 << uVar13 | (uVar5 >> 1) >> uVar4;
          uVar7 = uVar14 << uVar13;
          uVar13 = uVar5 << uVar13 | (uVar14 >> 1) >> uVar4;
        }
        if (0x7fffffff < param_6) {
          bVar17 = uVar7 == 0;
          uVar7 = -uVar7;
          bVar16 = -uVar13 < (uint)bVar17;
          uVar13 = -(uint)!bVar17 - uVar13;
          uVar14 = -uVar3;
          uVar3 = -(uint)!bVar16 - uVar3;
          uVar2 = -(uint)(bVar16 <= uVar14) - uVar2;
        }
      }
      *param_1 = uVar7;
      param_1[1] = uVar13;
      param_1[2] = uVar3;
      param_1[3] = uVar2;
    }
  }
  else {
    uVar3 = (param_6 & 0x7fffffff) >> 0x10;
    local_58[6] = param_5;
    uStack_3c = param_6;
    if (uVar3 == 0x7fff) {
      local_58[4] = 0;
      local_58[5] = 0;
      if ((param_3 != 0 || param_5 != 0) || ((param_6 & 0xffff) != 0 || param_4 != 0)) {
        local_58[4] = param_3;
        local_58[5] = param_4;
      }
      iVar8 = 0;
    }
    else if (uVar3 == 0) {
      if ((param_3 == 0 && param_5 == 0) && ((param_6 & 0xffff) == 0 && param_4 == 0)) {
        iVar8 = 0;
        local_58[4] = 0;
        local_58[5] = 0;
      }
      else {
        local_138[8] = param_3;
        local_138[9] = param_4;
        local_138[10] = param_5;
        local_138[0xb] = param_6;
        uVar14 = LZCOUNT(param_5 << 0x10 | param_4 >> 0x10) + 0x20;
        uVar3 = param_6 << 0x10 | param_5 >> 0x10;
        local_138[6] = 0;
        local_138[7] = 0;
        local_138[4] = 0;
        local_138[5] = 0;
        if (uVar3 != 0) {
          uVar14 = LZCOUNT(uVar3);
        }
        iVar8 = LZCOUNT(param_3 << 0x10) + 0x20;
        uVar3 = param_4 << 0x10 | param_3 >> 0x10;
        if (uVar3 != 0) {
          iVar8 = LZCOUNT(uVar3);
        }
        if (((param_5 | param_6) & 0xffff) == 0 && (param_4 | param_5) >> 0x10 == 0) {
          uVar14 = iVar8 + 0x40;
        }
        iVar8 = -(uVar14 + 1 >> 3 & 0xc);
        uVar3 = *(uint *)((int)local_168 + iVar8 + 0x50);
        uVar12 = *(uint *)((int)local_168 + iVar8 + 0x54);
        uVar5 = *(uint *)((int)local_168 + iVar8 + 0x58);
        uVar4 = uVar14 + 1 & 0x1f;
        uVar15 = uVar4 ^ 0x1f;
        bVar16 = (uVar14 & 0x7f) < 0x6f;
        local_58[6] = 0;
        if (bVar16) {
          local_58[6] = uVar5 << uVar4 | (uVar12 >> 1) >> uVar15;
        }
        local_58[5] = 0;
        if (bVar16) {
          local_58[5] = uVar12 << uVar4 | (uVar3 >> 1) >> uVar15;
        }
        uVar10 = 0;
        if (bVar16) {
          uVar10 = (ushort)(*(int *)((int)local_168 + iVar8 + 0x5c) << uVar4) |
                   (ushort)((uVar5 >> 1) >> uVar15);
        }
        local_58[4] = 0;
        if (bVar16) {
          local_58[4] = uVar3 << uVar4;
        }
        iVar8 = -0x3ffe - uVar14;
        uStack_3c = (param_6 & 0x80000000) + (uint)uVar10 | 0x3ffe0000;
      }
    }
    else {
      iVar8 = (param_6 >> 0x10 & 0x7fff) - 0x3ffe;
      local_58[4] = param_3;
      uStack_3c = param_6 & 0x8000ffff | 0x3ffe0000;
      local_58[5] = param_4;
    }
    uVar3 = 0x71;
    if (iVar8 == uVar2 * 8) {
      uVar3 = 0x72;
    }
    uVar2 = iVar8 - uVar3;
    local_174 = param_3;
    local_170 = param_4;
    if (0 < (int)uVar2) {
      FUN_00409008(&local_38,local_168 + 0x48,uVar3);
      local_174 = local_38;
      local_170 = local_34;
      param_5 = local_30;
      param_6 = uStack_2c;
    }
    uVar2 = uVar2 & ~((int)uVar2 >> 0x1f);
    uVar3 = (param_6 & 0x7fffffff) >> 0x10;
    if (uVar3 < 0x3fff) {
      uVar3 = 0;
      uVar14 = 0;
      uVar4 = 0;
      uVar5 = 0;
    }
    else if (uVar3 - 0x407e < 0xffffff80 || uVar3 == 0x3ffe) {
      uVar3 = ~((int)param_6 >> 0x1f);
      uVar14 = uVar3;
      uVar4 = uVar3;
      uVar5 = uVar3;
    }
    else {
      local_138[3] = param_6 & 0xffff | 0x10000;
      if (uVar3 < 0x406f) {
        uVar3 = 0x6f - (param_6 >> 0x10);
        local_150 = 0;
        uStack_14c = 0;
        local_158 = 0;
        uStack_154 = 0;
        local_168[0] = local_174;
        local_168[1] = local_170;
        local_168[2] = param_5;
        local_168[3] = local_138[3];
        uVar12 = (uVar3 & 0x7f) >> 5;
        uVar3 = uVar3 & 0x1f;
        uVar15 = uVar3 ^ 0x1f;
        uVar4 = local_168[uVar12 + 3] >> uVar3;
        uVar5 = (local_168[uVar12 + 3] << 1) << uVar15 | local_168[uVar12 + 2] >> uVar3;
        uVar14 = local_168[uVar12 + 1] >> uVar3 | (local_168[uVar12 + 2] << 1) << uVar15;
        uVar3 = local_168[uVar12] >> uVar3 | (local_168[uVar12 + 1] << 1) << uVar15;
      }
      else {
        local_138[0] = local_174;
        local_140 = 0;
        uStack_13c = 0;
        uVar12 = (param_6 >> 0x10) + 0x11;
        local_148 = 0;
        uStack_144 = 0;
        local_138[1] = local_170;
        local_138[2] = param_5;
        iVar8 = -(uVar12 >> 3 & 0xc);
        uVar12 = uVar12 & 0x1f;
        uVar5 = *(uint *)((int)local_168 + iVar8 + 0x38);
        uVar14 = uVar12 ^ 0x1f;
        uVar3 = *(uint *)((int)local_168 + iVar8 + 0x30);
        uVar15 = *(uint *)((int)local_168 + iVar8 + 0x34);
        uVar4 = *(int *)((int)local_168 + iVar8 + 0x3c) << uVar12 | (uVar5 >> 1) >> uVar14;
        uVar5 = uVar5 << uVar12 | (uVar15 >> 1) >> uVar14;
        uVar14 = uVar15 << uVar12 | (uVar3 >> 1) >> uVar14;
        uVar3 = uVar3 << uVar12;
      }
      if (0x7fffffff < param_6) {
        bVar17 = uVar3 == 0;
        uVar3 = -uVar3;
        bVar16 = -uVar14 < (uint)bVar17;
        uVar14 = -(uint)!bVar17 - uVar14;
        uVar12 = -uVar5;
        uVar5 = -(uint)!bVar16 - uVar5;
        uVar4 = -(uint)(bVar16 <= uVar12) - uVar4;
      }
    }
    uVar15 = (int)(uVar4 << 0xe) >> 0x1f;
    uVar12 = uVar2 >> 5;
    if (uVar12 != 0) {
      iVar8 = uVar12 << 2;
      puVar6 = param_1;
      do {
        *puVar6 = 0;
        iVar8 = iVar8 + -4;
        puVar6 = puVar6 + 1;
      } while (iVar8 != 0);
    }
    param_1[uVar12] = uVar15 << (uVar2 & 0x1f);
    if (uVar7 != uVar12 + 1) {
      iVar8 = uVar7 * 4 + uVar12 * -4 + -4;
      puVar6 = param_1 + uVar12 + 1;
      do {
        *puVar6 = uVar15;
        iVar8 = iVar8 + -4;
        puVar6 = puVar6 + 1;
      } while (iVar8 != 0);
    }
    uVar15 = uVar2 & 7;
    uVar12 = uVar5 << uVar15 | (uVar14 >> 1) >> (~uVar15 & 0x1f);
    uVar7 = (uVar3 >> 1) >> (uVar15 ^ 0x1f) | uVar14 << uVar15;
    iVar8 = uVar3 << uVar15;
    uVar3 = (uVar4 & 0x3ffff) << uVar15;
    uVar14 = uVar3 | (uVar5 >> 1) >> (uVar15 ^ 0x1f);
    bVar9 = (byte)(uVar3 >> 0x10);
    if ((uVar13 & 0xffff) == 0) {
      param_1 = (uint *)0x1;
    }
    bVar1 = *(byte *)((int)param_1 + (uVar2 >> 3));
    pbVar11 = (byte *)((int)param_1 + (uVar2 >> 3));
    if (uVar15 != 6) {
      if (uVar15 == 7) {
        pbVar11[0xf] = pbVar11[0xf] & 0xfe | (byte)((uVar4 & 0x20000) >> 0x11);
      }
      else {
        bVar9 = bVar9 | (byte)(-2 << (uVar2 + 1 & 7)) & pbVar11[0xe];
      }
    }
    pbVar11[0xe] = bVar9;
    pbVar11[3] = (byte)((uint)iVar8 >> 0x18);
    pbVar11[2] = (byte)((uint)iVar8 >> 0x10);
    pbVar11[1] = (byte)((uint)iVar8 >> 8);
    pbVar11[7] = (byte)(uVar7 >> 0x18);
    pbVar11[6] = (byte)(uVar7 >> 0x10);
    pbVar11[5] = (byte)(uVar7 >> 8);
    pbVar11[0xb] = (byte)(uVar12 >> 0x18);
    pbVar11[10] = (byte)(uVar12 >> 0x10);
    pbVar11[9] = (byte)(uVar12 >> 8);
    pbVar11[4] = (byte)uVar7;
    pbVar11[8] = (byte)uVar12;
    *pbVar11 = bVar1 & ~(byte)(-1 << uVar15) | (byte)iVar8;
    pbVar11[0xc] = (byte)uVar14;
    pbVar11[0xd] = (byte)(uVar14 >> 8);
  }
  return;
}

