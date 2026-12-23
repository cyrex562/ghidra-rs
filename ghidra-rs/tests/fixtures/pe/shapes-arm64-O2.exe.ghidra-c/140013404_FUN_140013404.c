
void FUN_140013404(undefined1 (*param_1) [16],ulonglong param_2,ulonglong param_3,ulonglong param_4,
                  ulonglong param_5,ulonglong *param_6)

{
  uint uVar1;
  bool bVar2;
  int iVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  ulonglong local_110;
  undefined8 uStack_108;
  uint local_fc;
  ulonglong local_f8;
  ulonglong uStack_f0;
  ulonglong local_e8;
  ulonglong uStack_e0;
  ulonglong local_d8;
  ulonglong uStack_d0;
  ulonglong local_c8;
  undefined8 uStack_c0;
  ulonglong local_b8;
  ulonglong uStack_b0;
  ulonglong local_a8 [2];
  undefined1 local_98 [16];
  ulonglong local_88;
  ulonglong uStack_80;
  ulonglong local_78;
  ulonglong uStack_70;
  
  if ((((param_3 ^ 0xffffffffffffffff) & 0x7fff000000000000) == 0) ||
     ((param_5 & 0x7fff000000000000) == 0x7fff000000000000)) {
LAB_140013544:
    auVar13 = FUN_14001a698(param_2,param_3,param_4,param_5);
    local_b8 = *param_6;
    uStack_b0 = param_6[1];
LAB_14001355c:
    auVar13 = FUN_14001c008(auVar13._0_8_,auVar13._8_8_,local_b8,uStack_b0);
LAB_140013560:
    *param_1 = auVar13;
  }
  else {
    uVar11 = param_6[1];
    if (((uVar11 ^ 0xffffffffffffffff) & 0x7fff000000000000) == 0) {
      uStack_80 = param_6[1];
      local_88 = *param_6;
    }
    else {
      iVar3 = FUN_14001c208(param_2,param_3,0,0);
      if ((iVar3 == 0) || (iVar3 = FUN_14001c208(param_4,param_5,0,0), iVar3 == 0))
      goto LAB_140013544;
      uVar12 = *param_6;
      iVar3 = FUN_14001c208(uVar12,uVar11,0,0);
      if (iVar3 == 0) {
        auVar13 = FUN_14001a698(param_2,param_3,param_4,param_5);
        goto LAB_140013560;
      }
      uVar4 = (ushort)(param_3 >> 0x30) & 0x7fff;
      if (uVar4 == 0x7fff) {
        iVar3 = 0;
        uVar7 = 0;
        if (param_2 != 0 || (param_3 & 0xffffffffffff) != 0) {
          uVar7 = param_2;
        }
      }
      else if ((param_3 & 0x7fff000000000000) == 0) {
        if (param_2 == 0 && (param_3 & 0xffffffffffff) == 0) {
          iVar3 = 0;
          uVar7 = 0;
        }
        else {
          uVar7 = param_2 >> 0x30 | param_3 << 0x10;
          uVar4 = (uint)LZCOUNT(uVar7);
          if (uVar7 == 0) {
            uVar4 = (int)LZCOUNT(param_2 << 0x10) + 0x40;
          }
          uVar1 = uVar4 + 1;
          uVar9 = param_2 << ((ulonglong)uVar1 & 0x3f);
          bVar2 = (uVar1 & 0x40) == 0;
          uVar8 = uVar9;
          if (bVar2) {
            uVar8 = param_3 << ((ulonglong)uVar1 & 0x3f) |
                    (param_2 >> 1) >> ((ulonglong)~uVar1 & 0x3f);
          }
          uVar7 = 0;
          if (bVar2) {
            uVar7 = uVar9;
          }
          if (0x6e < (uVar4 & 0x7f)) {
            uVar8 = 0;
            uVar7 = 0;
          }
          iVar3 = -0x3ffe - uVar4;
          param_3 = param_3 & 0x8000000000000000 | uVar8 & 0xffffffffffff | 0x3ffe000000000000;
        }
      }
      else {
        iVar3 = uVar4 - 0x3ffe;
        param_3 = param_3 & 0x8000ffffffffffff | 0x3ffe000000000000;
        uVar7 = param_2;
      }
      uVar4 = (ushort)(param_5 >> 0x30) & 0x7fff;
      if (uVar4 == 0x7fff) {
        iVar6 = 0;
        uVar8 = 0;
        if (param_4 != 0 || (param_5 & 0xffffffffffff) != 0) {
          uVar8 = param_4;
        }
      }
      else if ((param_5 & 0x7fff000000000000) == 0) {
        if (param_4 == 0 && (param_5 & 0xffffffffffff) == 0) {
          iVar6 = 0;
          uVar8 = 0;
        }
        else {
          uVar8 = param_4 >> 0x30 | param_5 << 0x10;
          uVar4 = (uint)LZCOUNT(uVar8);
          if (uVar8 == 0) {
            uVar4 = (int)LZCOUNT(param_4 << 0x10) + 0x40;
          }
          uVar1 = uVar4 + 1;
          uVar10 = param_4 << ((ulonglong)uVar1 & 0x3f);
          bVar2 = (uVar1 & 0x40) == 0;
          uVar9 = uVar10;
          if (bVar2) {
            uVar9 = param_5 << ((ulonglong)uVar1 & 0x3f) |
                    (param_4 >> 1) >> ((ulonglong)~uVar1 & 0x3f);
          }
          uVar8 = 0;
          if (bVar2) {
            uVar8 = uVar10;
          }
          if (0x6e < (uVar4 & 0x7f)) {
            uVar9 = 0;
            uVar8 = 0;
          }
          iVar6 = -0x3ffe - uVar4;
          param_5 = param_5 & 0x8000000000000000 | uVar9 & 0xffffffffffff | 0x3ffe000000000000;
        }
      }
      else {
        iVar6 = uVar4 - 0x3ffe;
        param_5 = param_5 & 0x8000ffffffffffff | 0x3ffe000000000000;
        uVar8 = param_4;
      }
      uVar4 = (ushort)(uVar11 >> 0x30) & 0x7fff;
      if (uVar4 == 0x7fff) {
        uVar9 = 0;
        if (uVar12 != 0 || (uVar11 & 0xffffffffffff) != 0) {
          uVar9 = uVar12;
        }
        iVar5 = iVar6 + iVar3;
        uVar12 = uVar9;
joined_r0x000140013748:
        if (0xe2 < iVar5) goto LAB_1400137ac;
LAB_140013774:
        local_e8 = uVar12;
        uStack_e0 = uVar11;
        FUN_14000a3c4(&local_d8,&local_e8,(ulonglong)(uint)-iVar5);
        local_f8 = local_d8;
        uStack_f0 = uStack_d0;
      }
      else {
        if ((uVar11 & 0x7fff000000000000) == 0) {
          if (uVar12 != 0 || (uVar11 & 0xffffffffffff) != 0) {
            uVar9 = uVar12 >> 0x30 | uVar11 << 0x10;
            uVar4 = (uint)LZCOUNT(uVar9);
            if (uVar9 == 0) {
              uVar4 = (int)LZCOUNT(uVar12 << 0x10) + 0x40;
            }
            uVar1 = uVar4 + 1;
            uVar10 = uVar12 << ((ulonglong)uVar1 & 0x3f);
            bVar2 = (uVar1 & 0x40) == 0;
            uVar9 = uVar10;
            if (bVar2) {
              uVar9 = uVar11 << ((ulonglong)uVar1 & 0x3f) |
                      (uVar12 >> 1) >> ((ulonglong)~uVar1 & 0x3f);
            }
            uVar12 = 0;
            if (bVar2) {
              uVar12 = uVar10;
            }
            if (0x6e < (uVar4 & 0x7f)) {
              uVar9 = 0;
              uVar12 = 0;
            }
            uVar11 = uVar11 & 0x8000000000000000 | uVar9 & 0xffffffffffff | 0x3ffe000000000000;
            iVar5 = (iVar6 + iVar3) - (-0x3ffe - uVar4);
            goto joined_r0x000140013748;
          }
          uVar12 = 0;
          iVar5 = iVar6 + iVar3;
        }
        else {
          uVar11 = uVar11 & 0x8000ffffffffffff | 0x3ffe000000000000;
          iVar5 = (iVar6 + iVar3) - (uVar4 - 0x3ffe);
        }
        if (iVar5 < 0xe3) goto LAB_140013774;
LAB_1400137ac:
        uStack_f0 = uVar11 & 0x8000000000000000 | 0x1000000000000;
        local_f8 = 0;
      }
      local_fc = iVar6 + iVar3;
      auVar13 = FUN_14001a698(uVar7,param_3,0x80000000000000,0x4038000000000000);
      auVar14 = FUN_14001b110(uVar7,param_3,auVar13._0_8_,auVar13._8_8_);
      auVar13 = FUN_14001c008(auVar14._0_8_,auVar14._8_8_,auVar13._0_8_,auVar13._8_8_);
      uVar9 = auVar13._8_8_;
      uVar11 = auVar13._0_8_;
      auVar13 = FUN_14001b110(uVar7,param_3,uVar11,uVar9);
      auVar14 = FUN_14001a698(uVar8,param_5,0x80000000000000,0x4038000000000000);
      auVar15 = FUN_14001b110(uVar8,param_5,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001c008(auVar15._0_8_,auVar15._8_8_,auVar14._0_8_,auVar14._8_8_);
      uVar7 = auVar14._8_8_;
      uVar12 = auVar14._0_8_;
      auVar14 = FUN_14001b110(uVar8,param_5,uVar12,uVar7);
      auVar15 = FUN_14001a698(uVar11,uVar9,uVar12,uVar7);
      auVar16 = FUN_14001a698(uVar11,uVar9,auVar14._0_8_,auVar14._8_8_);
      auVar17 = FUN_14001a698(auVar13._0_8_,auVar13._8_8_,uVar12,uVar7);
      auVar16 = FUN_14001c008(auVar16._0_8_,auVar16._8_8_,auVar17._0_8_,auVar17._8_8_);
      auVar17 = FUN_14001c008(auVar15._0_8_,auVar15._8_8_,auVar16._0_8_,auVar16._8_8_);
      uVar7 = auVar17._8_8_;
      uVar11 = auVar17._0_8_;
      auVar15 = FUN_14001b110(auVar15._0_8_,auVar15._8_8_,uVar11,uVar7);
      auVar15 = FUN_14001c008(auVar15._0_8_,auVar15._8_8_,auVar16._0_8_,auVar16._8_8_);
      auVar13 = FUN_14001a698(auVar13._0_8_,auVar13._8_8_,auVar14._0_8_,auVar14._8_8_);
      auVar13 = FUN_14001c008(auVar15._0_8_,auVar15._8_8_,auVar13._0_8_,auVar13._8_8_);
      auVar14 = FUN_14001c008(uVar11,uVar7,local_f8,uStack_f0);
      uVar8 = auVar14._8_8_;
      uVar12 = auVar14._0_8_;
      auVar14 = FUN_14001b110(uVar12,uVar8,uVar11,uVar7);
      auVar15 = FUN_14001b110(uVar12,uVar8,auVar14._0_8_,auVar14._8_8_);
      auVar15 = FUN_14001b110(uVar11,uVar7,auVar15._0_8_,auVar15._8_8_);
      auVar14 = FUN_14001b110(local_f8,uStack_f0,auVar14._0_8_,auVar14._8_8_);
      auVar14 = FUN_14001c008(auVar15._0_8_,auVar15._8_8_,auVar14._0_8_,auVar14._8_8_);
      iVar3 = FUN_14001c208(uVar12,uVar8,0,0);
      local_110 = auVar13._0_8_;
      uStack_108 = auVar13._8_8_;
      if (iVar3 == 0) {
        auVar13 = FUN_14001c008(uVar11,uVar7,local_f8,uStack_f0);
        local_c8 = local_110;
        uStack_c0 = uStack_108;
        FUN_14000a3c4(&local_b8,&local_c8,(ulonglong)local_fc);
        goto LAB_14001355c;
      }
      FUN_140013ca4((undefined1 (*) [16])local_a8,auVar14._0_8_,auVar14._8_8_,local_110,uStack_108);
      iVar3 = FUN_14000a780(uVar12,uVar8);
      if ((int)(iVar3 + local_fc) < -0x3ffe) {
        FUN_140013b60(&local_78,uVar12,uVar8,local_a8[0],local_a8[1],local_fc);
        local_88 = local_78;
        uStack_80 = uStack_70;
      }
      else {
        local_98 = FUN_14001c008(uVar12,uVar8,local_a8[0],local_a8[1]);
        FUN_14000a3c4(&local_88,(ulonglong *)local_98,(ulonglong)local_fc);
      }
    }
    *(ulonglong *)(*param_1 + 8) = uStack_80;
    *(ulonglong *)*param_1 = local_88;
  }
  return;
}

