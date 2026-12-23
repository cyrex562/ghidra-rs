
uint FUN_10007d90(uint *param_1,uint *param_2)

{
  uint uVar1;
  double *pdVar2;
  ushort uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  ushort uVar8;
  uint *puVar9;
  uint uVar10;
  ushort uVar11;
  uint uVar12;
  int iVar13;
  uint uVar14;
  uint *puVar15;
  uint *puVar16;
  uint uVar17;
  bool bVar18;
  uint in_fpscr;
  double dVar19;
  uint local_22c;
  uint local_228;
  uint local_224;
  uint *local_21c;
  uint local_214;
  uint local_210;
  uint local_20c;
  uint local_204;
  uint local_200 [9];
  uint uStack_1dc;
  undefined4 local_1d8;
  undefined4 uStack_1d4;
  undefined4 local_1d0;
  undefined4 uStack_1cc;
  undefined4 local_1c8;
  undefined4 uStack_1c4;
  uint local_1c0;
  undefined4 uStack_1bc;
  undefined4 local_1b8;
  undefined4 uStack_1b4;
  undefined4 local_1b0;
  undefined4 uStack_1ac;
  undefined4 local_1a8;
  undefined4 uStack_1a4;
  uint local_1a0;
  undefined4 uStack_19c;
  undefined2 local_198;
  uint local_190;
  undefined4 uStack_18c;
  ushort local_188;
  uint local_180;
  uint uStack_17c;
  ushort local_178;
  uint auStack_170 [4];
  uint auStack_160 [4];
  uint auStack_150 [4];
  uint auStack_140 [4];
  uint local_130 [4];
  uint local_120 [4];
  uint local_110 [4];
  uint local_100 [4];
  uint local_f0;
  undefined4 local_ec;
  ushort local_e8;
  uint local_e0;
  undefined4 uStack_dc;
  undefined2 local_d8;
  uint local_d0;
  undefined4 local_cc;
  ushort local_c8;
  uint local_c0;
  undefined4 local_bc;
  undefined2 local_b8;
  uint local_b0;
  uint local_ac;
  undefined2 local_a8;
  uint local_a0;
  undefined4 uStack_9c;
  uint local_98;
  double local_90;
  ulonglong local_88;
  undefined8 local_80;
  double local_78;
  double local_70;
  uint local_68;
  uint uStack_64;
  uint local_60;
  uint local_58;
  uint local_54;
  ushort local_50;
  uint local_48;
  uint local_44;
  ushort local_40;
  uint local_38;
  uint local_34;
  ushort local_30;
  
  uVar11 = (ushort)param_1[2];
  local_b0 = *param_1;
  local_ac = param_1[1];
  uVar17 = uVar11 & 0x7fff;
  uVar1 = uVar17 << 0x10 | local_ac >> 0x10;
  if (0x4018c90e < uVar1) {
    if (uVar17 == 0x7fff) {
      local_50 = (ushort)param_1[2];
      local_40 = local_50 ^ 0x8000;
      local_58 = local_b0;
      local_54 = local_ac;
      local_48 = local_b0;
      local_44 = local_ac;
      FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
      *param_2 = local_38;
      param_2[1] = local_34;
      *(ushort *)(param_2 + 2) = local_30;
      *(undefined8 *)(param_2 + 4) = *(undefined8 *)param_2;
      *(undefined8 *)(param_2 + 6) = *(undefined8 *)(param_2 + 2);
      return 0;
    }
    local_a8 = (undefined2)uVar17;
    if (uVar17 == 0x7fff) {
      iVar13 = 0x7fffffff;
      if (0x7fffffff < local_ac && (uint)(local_b0 == 0) <= 0x80000000 - local_ac) {
        iVar13 = -0x80000000;
      }
    }
    else if ((uVar11 & 0x7fff) == 0) {
      if ((local_b0 == 0 && (uVar11 & 0x7fff) == 0) && local_ac == 0) {
        iVar13 = -0x80000000;
      }
      else {
        iVar13 = LZCOUNT(local_b0 >> 0x10 | local_ac << 0x10) + 0x20;
        if (uVar1 != 0) {
          iVar13 = LZCOUNT(uVar1);
        }
        iVar4 = 0x40;
        if (local_b0 << 0x10 != 0) {
          iVar4 = LZCOUNT(local_b0 << 0x10);
        }
        if (((local_ac & 0xffff) == 0 && (uVar11 & 0x7fff) == 0) &&
            (local_b0 | local_ac) >> 0x10 == 0) {
          iVar13 = iVar4 + 0x40;
        }
        iVar13 = -0x3fee - iVar13;
      }
    }
    else {
      iVar13 = uVar17 - 0x3fff;
    }
    FUN_100090f4(&local_a0,&local_b0,0x17 - iVar13);
    local_50 = (ushort)local_98;
    uVar1 = (uint)(short)local_50;
    if ((local_98 & 0x7fff) < 0x3fff) {
      uVar10 = 0;
    }
    else if ((local_98 & 0x7fff) < 0x401e) {
      local_1a8 = 0;
      uStack_1a4 = 0;
      local_1b0 = 0;
      uStack_1ac = 0;
      local_1b8 = 0;
      uStack_1b4 = 0;
      local_1c0 = local_a0;
      uStack_1bc = uStack_9c;
      uVar5 = (0x3e - uVar1 & 0x7f) >> 5;
      uVar10 = 0x3e - uVar1 & 0x1f;
      uVar10 = local_200[uVar5 + 0x10] >> uVar10 | (local_200[uVar5 + 0x11] << 1) << (uVar10 ^ 0x1f)
      ;
      if (0x7fffffff < uVar1) {
        uVar10 = -uVar10;
      }
    }
    else {
      uVar10 = (int)uVar1 >> 0xf ^ 0x7fffffff;
    }
    local_90 = (double)VectorSignedToFloat(uVar10,(byte)(in_fpscr >> 0x16) & 3);
    uVar1 = (uint)((ulonglong)local_90 >> 0x20);
    uVar7 = SUB84(local_90,0);
    uVar5 = uVar1 & 0x7fffffff;
    if (uVar5 - 0x100000 < 0x7fe00000) {
      local_48 = uVar7 << 0xb;
      local_40 = (ushort)(uVar5 >> 0x14) + 0x3c00;
      local_44 = uVar1 << 0xb | uVar7 >> 0x15 | 0x80000000;
    }
    else if (uVar5 < 0x7ff00000) {
      if (uVar7 == 0 && ((ulonglong)local_90 & 0x7fffffff00000000) == 0) {
        local_48 = 0;
        local_44 = 0;
        local_40 = 0;
      }
      else {
        iVar13 = LZCOUNT(uVar7) + 0x20;
        if (((ulonglong)local_90 & 0x7fffffff00000000) != 0) {
          iVar13 = LZCOUNT(uVar5);
        }
        uVar1 = iVar13 + 0x75U & 0x7f;
        uVar6 = uVar1 - 0x15;
        local_48 = uVar7 << uVar1 + 0xb;
        if (-1 < (int)uVar6) {
          local_48 = 0;
        }
        uVar3 = 0x34 - (short)uVar1;
        local_44 = uVar7 >> (0x15 - uVar1 & 0xff) | uVar5 << uVar1 + 0xb;
        if (-1 < (int)uVar6) {
          local_44 = uVar7 << (uVar6 & 0xff);
        }
        local_44 = local_44 | 0x80000000;
        uVar8 = (ushort)(uVar7 >> (uVar3 & 0xff)) | (ushort)(uVar5 << (0x20 - uVar3 & 0xff));
        if (-1 < (int)(uVar3 - 0x20)) {
          uVar8 = (ushort)(uVar5 >> (uVar3 - 0x20 & 0xff));
        }
        local_40 = 0x3c01U - (short)uVar1 | uVar8 ^ 1;
      }
    }
    else {
      local_48 = uVar7 << 0xb;
      local_44 = uVar1 << 0xb | uVar7 >> 0x15 | 0x80000000;
      local_40 = 0x7fff;
    }
    local_58 = local_a0;
    local_54 = uStack_9c;
    if (0x7fffffff < uVar10) {
      local_40 = local_40 | 0x8000;
    }
    local_40 = local_40 ^ 0x8000;
    FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
    uVar1 = 0;
    FUN_1001f6aa(&local_68,0x4017,local_38,local_34,(uint)local_30,0,0,0x80000000,0x4017);
    local_50 = (ushort)local_60;
    uVar10 = (uint)(short)local_50;
    if (0x3ffe < (local_60 & 0x7fff)) {
      if ((local_60 & 0x7fff) < 0x401e) {
        local_1c8 = 0;
        uStack_1c4 = 0;
        local_1d0 = 0;
        uStack_1cc = 0;
        local_1d8 = 0;
        uStack_1d4 = 0;
        local_200[8] = local_68;
        uStack_1dc = uStack_64;
        uVar5 = (0x3e - uVar10 & 0x7f) >> 5;
        uVar1 = 0x3e - uVar10 & 0x1f;
        uVar1 = local_200[uVar5 + 8] >> uVar1 | (local_200[uVar5 + 9] << 1) << (uVar1 ^ 0x1f);
        if (0x7fffffff < uVar10) {
          uVar1 = -uVar1;
        }
      }
      else {
        uVar1 = (int)uVar10 >> 0xf ^ 0x7fffffff;
      }
    }
    local_88 = VectorSignedToFloat(uVar1,(byte)(in_fpscr >> 0x16) & 3);
    uVar10 = (uint)(local_88 >> 0x20);
    uVar7 = (uint)local_88;
    uVar5 = uVar10 & 0x7fffffff;
    if (uVar5 - 0x100000 < 0x7fe00000) {
      local_40 = (ushort)(uVar5 >> 0x14) + 0x3c00;
      local_44 = uVar10 << 0xb | uVar7 >> 0x15 | 0x80000000;
      local_48 = uVar7 << 0xb;
    }
    else if (uVar5 < 0x7ff00000) {
      if (uVar7 == 0 && (local_88 & 0x7fffffff00000000) == 0) {
        local_48 = 0;
        local_44 = 0;
        local_40 = 0;
      }
      else {
        iVar13 = LZCOUNT(uVar7) + 0x20;
        if ((local_88 & 0x7fffffff00000000) != 0) {
          iVar13 = LZCOUNT(uVar5);
        }
        uVar10 = iVar13 + 0x75U & 0x7f;
        local_48 = uVar7 << uVar10 + 0xb;
        local_44 = uVar5 << uVar10 + 0xb | uVar7 >> (0x15 - uVar10 & 0xff);
        if (-1 < (int)(uVar10 - 0x15)) {
          local_48 = 0;
          local_44 = uVar7 << (uVar10 - 0x15 & 0xff);
        }
        uVar3 = 0x34 - (short)uVar10;
        local_44 = local_44 | 0x80000000;
        uVar8 = (ushort)(uVar7 >> (uVar3 & 0xff)) | (ushort)(uVar5 << (0x20 - uVar3 & 0xff));
        if (-1 < (int)(uVar3 - 0x20)) {
          uVar8 = (ushort)(uVar5 >> (uVar3 - 0x20 & 0xff));
        }
        local_40 = 0x3c01U - (short)uVar10 | uVar8 ^ 1;
      }
    }
    else {
      local_48 = uVar7 << 0xb;
      local_44 = uVar10 << 0xb | uVar7 >> 0x15 | 0x80000000;
      local_40 = 0x7fff;
    }
    local_58 = local_68;
    local_54 = uStack_64;
    if (0x7fffffff < uVar1) {
      local_40 = local_40 | 0x8000;
    }
    local_40 = local_40 ^ 0x8000;
    FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
    FUN_1001f6aa(&local_68,0,local_38,local_34,(uint)local_30,0,0,0x80000000,0x4017);
    uVar1 = local_60 & 0x7fff;
    uVar10 = uStack_64 & 0x7fffffff;
    if ((uVar1 - 0x3c01 & 0xffff) < (uVar1 - 0x43ff & 0xffff)) {
      local_80._0_4_ = local_68 >> 0xb | uStack_64 << 0x15;
      uVar10 = uVar10 >> 0xb | local_60 << 0x14;
      if (0x400 < (local_68 & 0x7ff)) {
        bVar18 = 0xfffffffe < (uint)local_80;
        local_80._0_4_ = (uint)local_80 + 1;
        uVar10 = uVar10 + 0x40000000 + (uint)bVar18;
        goto LAB_10008a1e;
      }
      uVar10 = uVar10 + 0x40000000;
      if ((local_68 & 0x7ff) != 0x400) goto LAB_10008a1e;
      uVar1 = local_68 >> 0xb & 1;
      bVar18 = CARRY4((uint)local_80,uVar1);
      local_80._0_4_ = (uint)local_80 + uVar1;
    }
    else {
      if ((uVar1 == 0x7fff) && (local_68 != 0 || uVar10 != 0)) {
        uVar10 = uStack_64 >> 0xb | 0x7ff80000;
        local_80._0_4_ = local_68 >> 0xb | uStack_64 << 0x15;
        goto LAB_10008a1e;
      }
      if (0x43fe < uVar1) {
        local_80._0_4_ = 0;
        uVar10 = 0x7ff00000;
        goto LAB_10008a1e;
      }
      if (uVar1 < 0x3bc1) {
        local_80._0_4_ = 0;
        uVar10 = 0;
        goto LAB_10008a1e;
      }
      uVar5 = -local_60 & 0x3f;
      uVar1 = local_68 >> uVar5 | uVar10 << (0x20 - uVar5 & 0xff);
      uVar6 = local_68 >> (0x20 - uVar5 & 0xff) | uVar10 << uVar5;
      uVar7 = uVar5 - 0x20;
      bVar18 = -1 < (int)uVar7;
      if (bVar18) {
        uVar1 = uVar10 >> (uVar7 & 0xff);
        uVar6 = local_68 << (uVar7 & 0xff);
      }
      iVar13 = local_68 << uVar5;
      if (bVar18) {
        iVar13 = 0;
      }
      uVar10 = uVar10 >> uVar5;
      if (bVar18) {
        uVar10 = 0;
      }
      local_80._0_4_ = uVar1 >> 0xb | uVar10 << 0x15;
      uVar10 = uVar10 >> 0xb;
      uVar5 = (uint)(iVar13 != 0 || uVar6 != 0) | uVar1 & 0x7ff;
      if (uVar5 < 0x401) {
        if (uVar5 != 0x400) goto LAB_10008a1e;
        uVar1 = uVar1 >> 0xb & 1;
        bVar18 = CARRY4((uint)local_80,uVar1);
        local_80._0_4_ = (uint)local_80 + uVar1;
      }
      else {
        bVar18 = 0xfffffffe < (uint)local_80;
        local_80._0_4_ = (uint)local_80 + 1;
      }
    }
    uVar10 = uVar10 + bVar18;
LAB_10008a1e:
    iVar13 = 4;
    local_80._4_4_ = uVar10 | (local_60 & 0x8000) << 0x10;
    pdVar2 = (double *)&local_80;
    do {
      dVar19 = *pdVar2;
      pdVar2 = pdVar2 + -1;
      iVar13 = iVar13 + -1;
    } while (dVar19 == 0.0);
    uVar1 = FUN_100060c0(&local_90,&local_78,uVar17 - 0x4016,iVar13,2);
    dVar19 = local_70 + local_78;
    uVar7 = SUB84(dVar19,0);
    local_70 = local_70 - (dVar19 - local_78);
    uVar17 = (uint)((ulonglong)dVar19 >> 0x20) & 0x7fffffff;
    uVar5 = SUB84(local_70,0);
    uVar10 = (uint)((ulonglong)local_70 >> 0x20);
    uVar3 = (ushort)(uVar17 >> 0x10);
    if ((short)uVar11 < 0) {
      if (uVar17 - 0x100000 < 0x7fe00000) {
        uVar11 = (uVar3 >> 4) + 0x3c00;
        uVar6 = (uint)((longlong)dVar19 << 0xb);
        uVar14 = (uint)((ulonglong)((longlong)dVar19 << 0xb) >> 0x20) | 0x80000000;
      }
      else if (uVar17 < 0x7ff00000) {
        if (uVar7 == 0 && ((ulonglong)dVar19 & 0x7fffffff00000000) == 0) {
          uVar6 = 0;
          uVar14 = 0;
          uVar11 = 0;
        }
        else {
          iVar13 = LZCOUNT(uVar7) + 0x20;
          if (((ulonglong)dVar19 & 0x7fffffff00000000) != 0) {
            iVar13 = LZCOUNT(uVar17);
          }
          uVar12 = iVar13 + 0x75U & 0x7f;
          uVar6 = uVar7 << uVar12 + 0xb;
          uVar14 = uVar17 << uVar12 + 0xb | uVar7 >> (0x15 - uVar12 & 0xff);
          if (-1 < (int)(uVar12 - 0x15)) {
            uVar6 = 0;
            uVar14 = uVar7 << (uVar12 - 0x15 & 0xff);
          }
          uVar11 = 0x34 - (short)uVar12;
          uVar14 = uVar14 | 0x80000000;
          uVar3 = (ushort)(uVar7 >> (uVar11 & 0xff)) | (ushort)(uVar17 << (0x20 - uVar11 & 0xff));
          if (-1 < (int)(uVar11 - 0x20)) {
            uVar3 = (ushort)(uVar17 >> (uVar11 - 0x20 & 0xff));
          }
          uVar11 = uVar3 ^ 1 | 0x3c01U - (short)uVar12;
        }
      }
      else {
        uVar6 = (uint)((longlong)dVar19 << 0xb);
        uVar11 = 0x7fff;
        uVar14 = (uint)((ulonglong)((longlong)dVar19 << 0xb) >> 0x20) | 0x80000000;
      }
      *param_2 = uVar6;
      param_2[1] = uVar14;
      if (0x7fffffffffffffff < (ulonglong)dVar19) {
        uVar11 = uVar11 | 0x8000;
      }
      *(ushort *)(param_2 + 2) = uVar11 ^ 0x8000;
      uVar10 = uVar10 & 0x7fffffff;
      if (uVar10 - 0x100000 < 0x7fe00000) {
        uVar11 = (ushort)(uVar10 >> 0x14) + 0x3c00;
        uVar7 = (uint)((ulonglong)((longlong)local_70 << 0xb) >> 0x20) | 0x80000000;
        uVar17 = (uint)((longlong)local_70 << 0xb);
      }
      else if (uVar10 < 0x7ff00000) {
        if (uVar5 == 0 && ((ulonglong)local_70 & 0x7fffffff00000000) == 0) {
          uVar17 = 0;
          uVar7 = 0;
          uVar11 = 0;
        }
        else {
          iVar13 = LZCOUNT(uVar5) + 0x20;
          if (((ulonglong)local_70 & 0x7fffffff00000000) != 0) {
            iVar13 = LZCOUNT(uVar10);
          }
          uVar6 = iVar13 + 0x75U & 0x7f;
          uVar17 = uVar5 << uVar6 + 0xb;
          uVar7 = uVar10 << uVar6 + 0xb | uVar5 >> (0x15 - uVar6 & 0xff);
          if (-1 < (int)(uVar6 - 0x15)) {
            uVar17 = 0;
            uVar7 = uVar5 << (uVar6 - 0x15 & 0xff);
          }
          uVar7 = uVar7 | 0x80000000;
          uVar11 = 0x34 - (short)uVar6;
          uVar3 = (ushort)(uVar5 >> (uVar11 & 0xff)) | (ushort)(uVar10 << (0x20 - uVar11 & 0xff));
          if (-1 < (int)(uVar11 - 0x20)) {
            uVar3 = (ushort)(uVar10 >> (uVar11 - 0x20 & 0xff));
          }
          uVar11 = uVar3 ^ 1 | 0x3c01U - (short)uVar6;
        }
      }
      else {
        uVar11 = 0x7fff;
        uVar7 = (uint)((ulonglong)((longlong)local_70 << 0xb) >> 0x20) | 0x80000000;
        uVar17 = (uint)((longlong)local_70 << 0xb);
      }
      param_2[4] = uVar17;
      param_2[5] = uVar7;
      if (0x7fffffffffffffff < (ulonglong)local_70) {
        uVar11 = uVar11 | 0x8000;
      }
      *(ushort *)(param_2 + 6) = uVar11 ^ 0x8000;
      return -uVar1;
    }
    if (uVar17 - 0x100000 < 0x7fe00000) {
      uVar11 = (uVar3 >> 4) + 0x3c00;
      uVar6 = (uint)((longlong)dVar19 << 0xb);
      uVar14 = (uint)((ulonglong)((longlong)dVar19 << 0xb) >> 0x20) | 0x80000000;
    }
    else if (uVar17 < 0x7ff00000) {
      if (uVar7 == 0 && ((ulonglong)dVar19 & 0x7fffffff00000000) == 0) {
        uVar6 = 0;
        uVar14 = 0;
        uVar11 = 0;
      }
      else {
        iVar13 = LZCOUNT(uVar7) + 0x20;
        if (((ulonglong)dVar19 & 0x7fffffff00000000) != 0) {
          iVar13 = LZCOUNT(uVar17);
        }
        uVar12 = iVar13 + 0x75U & 0x7f;
        uVar6 = uVar7 << uVar12 + 0xb;
        uVar14 = uVar17 << uVar12 + 0xb | uVar7 >> (0x15 - uVar12 & 0xff);
        if (-1 < (int)(uVar12 - 0x15)) {
          uVar6 = 0;
          uVar14 = uVar7 << (uVar12 - 0x15 & 0xff);
        }
        uVar11 = 0x34 - (short)uVar12;
        uVar14 = uVar14 | 0x80000000;
        uVar3 = (ushort)(uVar7 >> (uVar11 & 0xff)) | (ushort)(uVar17 << (0x20 - uVar11 & 0xff));
        if (-1 < (int)(uVar11 - 0x20)) {
          uVar3 = (ushort)(uVar17 >> (uVar11 - 0x20 & 0xff));
        }
        uVar11 = uVar3 ^ 1 | 0x3c01U - (short)uVar12;
      }
    }
    else {
      uVar6 = (uint)((longlong)dVar19 << 0xb);
      uVar11 = 0x7fff;
      uVar14 = (uint)((ulonglong)((longlong)dVar19 << 0xb) >> 0x20) | 0x80000000;
    }
    *param_2 = uVar6;
    param_2[1] = uVar14;
    if (0x7fffffffffffffff < (ulonglong)dVar19) {
      uVar11 = uVar11 | 0x8000;
    }
    *(ushort *)(param_2 + 2) = uVar11;
    uVar10 = uVar10 & 0x7fffffff;
    if (uVar10 - 0x100000 < 0x7fe00000) {
      uVar11 = (ushort)(uVar10 >> 0x14) + 0x3c00;
      uVar7 = (uint)((ulonglong)((longlong)local_70 << 0xb) >> 0x20) | 0x80000000;
      uVar17 = (uint)((longlong)local_70 << 0xb);
    }
    else if (uVar10 < 0x7ff00000) {
      if (uVar5 == 0 && ((ulonglong)local_70 & 0x7fffffff00000000) == 0) {
        uVar17 = 0;
        uVar7 = 0;
        uVar11 = 0;
      }
      else {
        iVar13 = LZCOUNT(uVar5) + 0x20;
        if (((ulonglong)local_70 & 0x7fffffff00000000) != 0) {
          iVar13 = LZCOUNT(uVar10);
        }
        uVar6 = iVar13 + 0x75U & 0x7f;
        uVar17 = uVar5 << uVar6 + 0xb;
        uVar7 = uVar10 << uVar6 + 0xb | uVar5 >> (0x15 - uVar6 & 0xff);
        if (-1 < (int)(uVar6 - 0x15)) {
          uVar17 = 0;
          uVar7 = uVar5 << (uVar6 - 0x15 & 0xff);
        }
        uVar7 = uVar7 | 0x80000000;
        uVar11 = 0x34 - (short)uVar6;
        uVar3 = (ushort)(uVar5 >> (uVar11 & 0xff)) | (ushort)(uVar10 << (0x20 - uVar11 & 0xff));
        if (-1 < (int)(uVar11 - 0x20)) {
          uVar3 = (ushort)(uVar10 >> (uVar11 - 0x20 & 0xff));
        }
        uVar11 = uVar3 ^ 1 | 0x3c01U - (short)uVar6;
      }
    }
    else {
      uVar11 = 0x7fff;
      uVar7 = (uint)((ulonglong)((longlong)local_70 << 0xb) >> 0x20) | 0x80000000;
      uVar17 = (uint)((longlong)local_70 << 0xb);
    }
    param_2[4] = uVar17;
    param_2[5] = uVar7;
    if (0x7fffffffffffffff < (ulonglong)local_70) {
      uVar11 = uVar11 | 0x8000;
    }
    *(ushort *)(param_2 + 6) = uVar11;
    return uVar1;
  }
  FUN_1001f6aa(local_200 + 0x18,param_1[3],local_b0,local_ac,param_1[2],param_1[3],0x4e44152a,
               0xa2f9836e,0x3ffe);
  local_58 = local_1a0;
  local_54 = uStack_19c;
  local_50 = local_198;
  local_48 = 0;
  local_44 = 0xc0000000;
  local_40 = 0x403e;
  FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
  local_58 = local_38;
  local_54 = local_34;
  local_50 = local_30;
  local_40 = 0xc03e;
  local_48 = 0;
  local_44 = 0xc0000000;
  FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
  uVar11 = local_30;
  local_20c = local_34;
  local_210 = local_38;
  local_22c = 0;
  uVar1 = (uint)(short)local_30;
  if (0x3ffe < (local_30 & 0x7fff)) {
    if ((local_30 & 0x7fff) < 0x401e) {
      local_200[6] = 0;
      local_200[7] = 0;
      local_200[4] = 0;
      local_200[5] = 0;
      local_200[2] = 0;
      local_200[3] = 0;
      local_200[0] = local_38;
      local_200[1] = local_34;
      uVar5 = (0x3e - uVar1 & 0x7f) >> 5;
      uVar10 = 0x3e - uVar1 & 0x1f;
      local_22c = local_200[uVar5] >> uVar10 | (local_200[uVar5 + 1] << 1) << (uVar10 ^ 0x1f);
      if (0x7fffffff < uVar1) {
        local_22c = -local_22c;
      }
    }
    else {
      local_22c = (int)uVar1 >> 0xf ^ 0x7fffffff;
    }
  }
  local_214 = (uint)local_30;
  FUN_1001f6aa(&local_190,uVar1,local_38,local_34,local_214,0,0x22000000,0xc90fdaa2,0x3fff);
  local_58 = *param_1;
  local_54 = param_1[1];
  local_40 = local_188 ^ 0x8000;
  local_50 = (ushort)param_1[2];
  local_48 = local_190;
  local_44 = uStack_18c;
  FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
  uVar3 = local_30;
  uVar10 = local_34;
  uVar1 = local_38;
  FUN_1001f6aa(&local_180,0x973dcb3b,local_210,local_20c,local_214,0,0x399d747f,0x973dcb3b,0xbfd7);
  local_48 = local_180;
  local_44 = uStack_17c;
  local_204 = uStack_17c;
  local_58 = uVar1;
  local_54 = uVar10;
  local_50 = uVar3;
  local_40 = local_178 ^ 0x8000;
  FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
  local_22c = local_22c & 0x7fffffff;
  if (((~(int)(short)local_30 & 0x7fffU) == 0) && (local_34 != 0x80000000 || local_38 != 0)) {
LAB_10008056:
    local_58 = uVar1;
    local_54 = uVar10;
    local_50 = uVar3;
    local_224 = local_180;
    local_48 = local_180;
    local_44 = uStack_17c;
    local_40 = local_178 ^ 0x8000;
    FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
    uVar5 = (uint)local_30;
    if (((~uVar5 & 0x7fff) != 0) || (!(local_34 != 0x80000000 || local_38 != 0))) {
      if (((-1 < (short)local_30) &&
          (!((local_38 == 0x2168c235 && local_34 == 0xc90fdaa2) && uVar5 == 0x3ffe))) &&
         (!(uVar5 < 0x3fff &&
           (uint)(0xc90fdaa2 < local_34 || local_34 + 0x36f0255e < (uint)(0x2168c234 < local_38)) <=
           uVar5 - 0x3ffe))) {
        puVar9 = local_130;
        FUN_10021118(puVar9,0x80000000,local_210,local_20c,uVar11,0,0,0x80000000,0x3fff);
        local_22c = local_22c + 1;
        local_21c = local_100;
        puVar16 = local_110;
        puVar15 = local_120;
        goto LAB_100081f8;
      }
    }
    local_228 = 0;
  }
  else {
    uVar5 = (uint)local_30;
    if (((uint)(int)(short)local_30 < 0x80000000) ||
       ((uVar5 == 0xbffe && (local_34 == 0xc90fdaa2 && local_38 == 0x2168c235) ||
        (uVar5 < 0xbffe ||
         0xbffe - uVar5 <
         (uint)(local_34 < 0xc90fdaa2 || 0xc90fdaa2 - local_34 < (uint)(local_38 < 0x2168c235))))))
    goto LAB_10008056;
    puVar9 = auStack_170;
    FUN_10020630(puVar9,0x80000000,local_210,local_20c,uVar11,0,0,0x80000000,0x3fff);
    puVar16 = auStack_150;
    puVar15 = auStack_160;
    local_22c = local_22c - 1;
    local_21c = auStack_140;
LAB_100081f8:
    local_210 = *puVar9;
    local_20c = puVar9[1];
    local_214 = puVar9[2];
    local_228 = puVar9[3];
    FUN_1001f6aa(puVar15,0xc90fdaa2,local_210,local_20c,local_214,local_228,0x22000000,0xc90fdaa2,
                 0x3fff);
    FUN_10020630(puVar16,param_1[3],*param_1,param_1[1],(short)param_1[2],param_1[3],*puVar15,
                 puVar15[1],(ushort)puVar15[2]);
    uVar1 = *puVar16;
    uVar10 = puVar16[1];
    uVar3 = (ushort)puVar16[2];
    FUN_1001f6aa(local_21c,0x973dcb3b,local_210,local_20c,local_214,local_228,0x399d747f,0x973dcb3b,
                 0xbfd7);
    local_224 = *local_21c;
    local_204 = local_21c[1];
    local_178 = (ushort)local_21c[2];
  }
  local_44 = local_204;
  uVar11 = local_178 ^ 0x8000;
  local_48 = local_224;
  local_58 = uVar1;
  local_54 = uVar10;
  local_50 = uVar3;
  local_40 = uVar11;
  FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
  *(ushort *)(param_2 + 2) = local_30;
  *param_2 = local_38;
  param_2[1] = local_34;
  if (0x16 < (int)(uVar17 - (local_30 & 0x7fff))) {
    FUN_1001f6aa(&local_f0,0x973dcb3b,local_210,local_20c,local_214,local_228,0x3a000000,0x973dcb3b,
                 0xbfd7);
    local_48 = local_f0;
    local_44 = local_ec;
    local_58 = uVar1;
    local_54 = uVar10;
    local_50 = uVar3;
    local_40 = local_e8 ^ 0x8000;
    FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
    uVar8 = local_30;
    uVar7 = local_34;
    uVar5 = local_38;
    FUN_1001f6aa(&local_e0,0x3fae,local_210,local_20c,local_214,local_228,0x39a25205,0xc51701b8,
                 0x3fae);
    local_40 = uVar8 ^ 0x8000;
    local_44 = uVar7;
    local_48 = uVar5;
    local_58 = uVar1;
    local_54 = uVar10;
    local_50 = uVar3;
    FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
    local_58 = local_38;
    local_54 = local_34;
    local_44 = local_ec;
    local_48 = local_f0;
    local_50 = local_30;
    local_40 = local_e8 ^ 0x8000;
    FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
    local_48 = local_38;
    local_44 = local_34;
    local_40 = local_30 ^ 0x8000;
    local_54 = uStack_dc;
    local_58 = local_e0;
    local_50 = local_d8;
    FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
    local_224 = local_38;
    local_204 = local_34;
    uVar11 = local_30 ^ 0x8000;
    local_48 = local_38;
    local_44 = local_34;
    local_58 = uVar5;
    local_54 = uVar7;
    local_50 = uVar8;
    local_40 = uVar11;
    FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
    *(ushort *)(param_2 + 2) = local_30;
    *param_2 = local_38;
    param_2[1] = local_34;
    if ((int)(uVar17 - (local_30 & 0x7fff)) < 0x3e) {
      uVar10 = uVar7;
      uVar1 = uVar5;
      uVar3 = uVar8;
    }
    else {
      FUN_1001f6aa(&local_d0,local_34,local_210,local_20c,local_214,local_228,0x3a000000,0xc51701b8,
                   0x3fae);
      local_48 = local_d0;
      local_44 = local_cc;
      local_54 = uVar7;
      local_58 = uVar5;
      local_50 = uVar8;
      local_40 = local_c8 ^ 0x8000;
      FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
      uVar3 = local_30;
      uVar10 = local_34;
      uVar1 = local_38;
      FUN_1001f6aa(&local_c0,0xbb5bf6c7,local_210,local_20c,local_214,local_228,0xddd660ce,
                   0xbb5bf6c7,0xbf85);
      local_40 = uVar3 ^ 0x8000;
      local_58 = uVar5;
      local_54 = uVar7;
      local_50 = uVar8;
      local_48 = uVar1;
      local_44 = uVar10;
      FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
      local_58 = local_38;
      local_54 = local_34;
      local_44 = local_cc;
      local_48 = local_d0;
      local_50 = local_30;
      local_40 = local_c8 ^ 0x8000;
      FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
      local_48 = local_38;
      local_44 = local_34;
      local_40 = local_30 ^ 0x8000;
      local_58 = local_c0;
      local_54 = local_bc;
      local_50 = local_b8;
      FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
      local_224 = local_38;
      local_204 = local_34;
      uVar11 = local_30 ^ 0x8000;
      local_48 = local_38;
      local_44 = local_34;
      local_58 = uVar1;
      local_54 = uVar10;
      local_50 = uVar3;
      local_40 = uVar11;
      FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
      *param_2 = local_38;
      param_2[1] = local_34;
      *(ushort *)(param_2 + 2) = local_30;
    }
  }
  local_40 = (ushort)param_2[2] ^ 0x8000;
  local_58 = uVar1;
  local_54 = uVar10;
  local_50 = uVar3;
  FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
  local_58 = local_38;
  local_54 = local_34;
  local_50 = local_30;
  local_44 = local_204;
  local_48 = local_224;
  local_40 = uVar11;
  FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
  param_2[4] = local_38;
  param_2[5] = local_34;
  *(ushort *)(param_2 + 6) = local_30;
  return local_22c;
}

