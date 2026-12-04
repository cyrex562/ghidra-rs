
uint FUN_140001030(uint param_1,undefined8 param_2,ulonglong param_3,undefined *param_4)

{
  longlong *plVar1;
  longlong *plVar2;
  longlong *plVar3;
  longlong lVar4;
  void *pvVar5;
  undefined8 *puVar6;
  uint uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  undefined **ppuVar10;
  ulonglong uVar11;
  int *piVar12;
  int iVar13;
  int iVar14;
  undefined **ppuVar15;
  ulonglong uVar16;
  uint uVar17;
  ulonglong uVar18;
  int iVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  undefined2 *puVar23;
  int iVar24;
  int iVar25;
  int iVar26;
  int iVar27;
  int iVar28;
  int iVar29;
  int iVar30;
  int iVar31;
  int *local_f0;
  ulonglong local_e8;
  ulonglong local_e0;
  undefined1 local_d8 [16];
  int *local_c8;
  int local_bc;
  int local_b8;
  uint local_b4;
  uint local_b0;
  int local_ac;
  int local_a8;
  int local_a4;
  byte local_a0;
  undefined2 local_9f;
  undefined1 local_9d;
  uint local_98;
  undefined2 *local_90;
  undefined1 local_88 [8];
  int *local_80;
  undefined8 *local_78;
  int local_6c;
  int local_68;
  int local_64;
  int local_60;
  uint local_5c;
  ulonglong local_58;
  int local_50;
  int local_4c;
  int local_48;
  byte local_41;
  
  FUN_140002530();
  DAT_14006f220 = DAT_14006f220 + 2;
  local_a0 = 4;
  local_9f = 0x3d6e;
  local_9d = 0;
  FUN_14000c320((ulonglong *)local_88,(ulonglong)param_1,param_3,param_4);
  piVar12 = (int *)((ulonglong)local_88 >> 1 & 0x7f);
  puVar6 = (undefined8 *)(local_88 + 1);
  if (((ulonglong)(byte)local_88[0] & 1) != 0) {
    piVar12 = local_80;
    puVar6 = local_78;
  }
  FUN_140006f90((ulonglong *)&local_a0,puVar6,(ulonglong)piVar12);
  if (((ulonglong)(byte)local_88[0] & 1) != 0) {
    FUN_140004d10(local_78);
  }
  plVar1 = (longlong *)FUN_140004c30(0x18,puVar6,piVar12,param_4);
  uVar21 = param_1 + 2;
  *(undefined4 *)(plVar1 + 1) = 10;
  DAT_14006f220 = DAT_14006f220 + 1;
  *plVar1 = (longlong)&PTR_FUN_140055058;
  *(uint *)((longlong)plVar1 + 0xc) = uVar21;
  *(undefined4 *)(plVar1 + 2) = 3;
  plVar2 = (longlong *)FUN_140004c30(0x18,puVar6,piVar12,param_4);
  uVar7 = param_1 + 1;
  local_e8 = (ulonglong)uVar7;
  *(undefined4 *)(plVar2 + 1) = 0xb;
  DAT_14006f220 = DAT_14006f220 + 1;
  *(uint *)((longlong)plVar2 + 0xc) = uVar7;
  *(uint *)(plVar2 + 2) = uVar7;
  *plVar2 = (longlong)&PTR_FUN_140055248;
  *(uint *)((longlong)plVar2 + 0x14) = uVar7;
  plVar3 = (longlong *)FUN_140004c30(0x10,puVar6,piVar12,param_4);
  *(undefined4 *)(plVar3 + 1) = 0xc;
  uVar7 = DAT_14006f220;
  local_6c = DAT_14006f220 + 1;
  DAT_14006f220 = local_6c;
  *plVar3 = (longlong)&PTR_FUN_140055110;
  *(uint *)((longlong)plVar3 + 0xc) = param_1;
  local_58 = (ulonglong)param_1;
  lVar4 = FUN_140003560(plVar1,&PTR_PTR_1400550a8,(longlong *)&PTR_PTR_140055270,0);
  if (lVar4 == 0) {
    lVar4 = FUN_140003560(plVar1,&PTR_PTR_1400550a8,(longlong *)&PTR_PTR_140055080,0);
    local_68 = 200;
    if (lVar4 == 0) {
      lVar4 = FUN_140003560(plVar1,&PTR_PTR_1400550a8,(longlong *)&PTR_PTR_140055138,0);
      local_68 = 300;
      if (lVar4 == 0) {
        local_68 = 0;
      }
    }
  }
  else {
    local_68 = *(int *)(lVar4 + 0x14) + 100;
  }
  lVar4 = FUN_140003560(plVar2,&PTR_PTR_1400550a8,(longlong *)&PTR_PTR_140055270,0);
  if (lVar4 == 0) {
    lVar4 = FUN_140003560(plVar2,&PTR_PTR_1400550a8,(longlong *)&PTR_PTR_140055080,0);
    iVar19 = 200;
    if (lVar4 == 0) {
      lVar4 = FUN_140003560(plVar2,&PTR_PTR_1400550a8,(longlong *)&PTR_PTR_140055138,0);
      iVar19 = 300;
      if (lVar4 == 0) {
        iVar19 = 0;
      }
    }
  }
  else {
    iVar19 = *(int *)(lVar4 + 0x14) + 100;
  }
  ppuVar10 = &PTR_PTR_1400550a8;
  ppuVar15 = &PTR_PTR_140055270;
  uVar18 = 0;
  lVar4 = FUN_140003560(plVar3,&PTR_PTR_1400550a8,(longlong *)&PTR_PTR_140055270,0);
  local_64 = iVar19;
  if (lVar4 == 0) {
    ppuVar10 = &PTR_PTR_1400550a8;
    ppuVar15 = &PTR_PTR_140055080;
    uVar18 = 0;
    lVar4 = FUN_140003560(plVar3,&PTR_PTR_1400550a8,(longlong *)&PTR_PTR_140055080,0);
    local_60 = 200;
    if (lVar4 == 0) {
      ppuVar10 = &PTR_PTR_1400550a8;
      ppuVar15 = &PTR_PTR_140055138;
      uVar18 = 0;
      lVar4 = FUN_140003560(plVar3,&PTR_PTR_1400550a8,(longlong *)&PTR_PTR_140055138,0);
      local_60 = 300;
      if (lVar4 == 0) {
        local_60 = 0;
      }
    }
  }
  else {
    local_60 = *(int *)(lVar4 + 0x14) + 100;
  }
  uVar9 = local_58;
  iVar19 = (int)local_58;
  local_50 = iVar19 + uVar21;
  *(int *)((longlong)plVar1 + 0xc) = local_50;
  uVar20 = iVar19 + 3;
  *(uint *)(plVar1 + 2) = uVar20;
  *plVar1 = (longlong)&PTR_FUN_1400550d8;
  DAT_14006f220 = uVar7;
  FUN_140004d10(plVar1);
  (**(code **)(*plVar2 + 8))(plVar2);
  (**(code **)(*plVar3 + 8))(plVar3);
  local_5c = DAT_14006f220;
  pvVar5 = (void *)FUN_140004cd0(0x20,ppuVar10,ppuVar15,uVar18);
  puVar6 = (undefined8 *)FUN_140004cd0(0x20,ppuVar10,ppuVar15,uVar18);
  uVar11 = 0x400000000;
  if (iVar19 < -4) {
    *puVar6 = 0;
    puVar6[1] = 0x200000000;
    puVar6[2] = 0x400000000;
    puVar6[3] = 0x600000000;
    uVar16 = 0;
    uVar7 = 0;
    local_48 = 0;
  }
  else {
    uVar18 = 0;
    uVar22 = 0;
    if (iVar19 + 4 < 1) {
LAB_1400013f7:
      uVar7 = 8;
      if (uVar22 != 8) {
        iVar24 = (int)uVar18;
        uVar18 = (ulonglong)(int)uVar22;
        uVar7 = uVar22 + 1;
        *(int *)((longlong)pvVar5 + uVar18 * 4) = iVar24 * 3;
      }
    }
    else {
      uVar18 = 0;
      iVar24 = 3;
      uVar7 = 0;
      do {
        uVar22 = 8;
        iVar13 = 8;
        if (uVar7 != 8) {
          iVar13 = uVar7 + 1;
          *(int *)((longlong)pvVar5 + (longlong)(int)uVar7 * 4) = iVar24 + -3;
        }
        if (iVar13 != 8) {
          uVar22 = iVar13 + 1;
          *(int *)((longlong)pvVar5 + (longlong)iVar13 * 4) = iVar24;
        }
        uVar17 = (int)uVar18 + 2;
        uVar18 = (ulonglong)uVar17;
        iVar24 = iVar24 + 6;
        uVar7 = uVar22;
      } while ((iVar19 + 5U & 0xfffffffe) != uVar17);
      uVar9 = local_58;
      if ((iVar19 + 5U & 1) != 0) goto LAB_1400013f7;
    }
    *puVar6 = 0;
    puVar6[1] = 0x200000000;
    puVar6[2] = 0x400000000;
    puVar6[3] = 0x600000000;
    if ((int)uVar7 < 1) {
      uVar16 = 0;
      local_48 = 0;
    }
    else {
      uVar22 = *(uint *)((longlong)pvVar5 + (ulonglong)(uVar7 - 1) * 4);
      uVar16 = (ulonglong)uVar22;
      if (uVar7 - 1 != 0) {
        uVar7 = uVar7 - 2;
        uVar16 = (ulonglong)(uVar22 + *(int *)((longlong)pvVar5 + (ulonglong)uVar7 * 4));
        if (uVar7 != 0) {
          if (uVar7 < 8) {
            uVar8 = 0;
            uVar11 = 0;
LAB_1400014c0:
            do {
              uVar11 = (ulonglong)(uint)((int)uVar11 + *(int *)((longlong)pvVar5 + uVar8 * 4));
              uVar8 = uVar8 + 1;
            } while (uVar7 != uVar8);
          }
          else {
            uVar8 = (ulonglong)(uVar7 & 0x7ffffff8);
            iVar24 = 0;
            iVar13 = 0;
            iVar14 = 0;
            iVar25 = 0;
            uVar11 = 0;
            iVar26 = 0;
            iVar27 = 0;
            iVar28 = 0;
            iVar29 = 0;
            do {
              piVar12 = (int *)((longlong)pvVar5 + uVar11 * 4);
              iVar26 = iVar26 + *piVar12;
              iVar27 = iVar27 + piVar12[1];
              iVar28 = iVar28 + piVar12[2];
              iVar29 = iVar29 + piVar12[3];
              piVar12 = (int *)((longlong)pvVar5 + uVar11 * 4 + 0x10);
              iVar24 = iVar24 + *piVar12;
              iVar13 = iVar13 + piVar12[1];
              iVar14 = iVar14 + piVar12[2];
              iVar25 = iVar25 + piVar12[3];
              uVar11 = uVar11 + 8;
            } while (uVar8 != uVar11);
            uVar11 = (ulonglong)
                     (uint)(iVar25 + iVar29 + iVar13 + iVar27 + iVar14 + iVar28 + iVar24 + iVar26);
            if ((uVar7 & 0x7ffffff8) != uVar7) goto LAB_1400014c0;
          }
          local_48 = (int)uVar11;
          goto LAB_1400014cf;
        }
      }
      local_48 = 0;
      uVar7 = 0;
    }
  }
LAB_1400014cf:
  iVar24 = (int)uVar9;
  iVar13 = iVar24 + 5;
  uVar8 = uVar16;
  local_e0 = (ulonglong)uVar21;
  FUN_140004d40(puVar6);
  FUN_140004d40(pvVar5);
  if (iVar24 < -2) {
LAB_14000152e:
    local_b4 = 5;
  }
  else {
    uVar11 = (local_e8 & 0xffffffff) * (ulonglong)uVar21;
    uVar22 = (int)(uVar11 >> 1) * 3 + (iVar24 * 2 + 1) * uVar21 + iVar24 * 2 +
             ((uint)((int)uVar11 * iVar24) >> 1) * 0x55555556;
    uVar11 = (ulonglong)uVar22;
    local_b4 = 0x3c;
    if (uVar22 < 0x3c) {
      local_b4 = uVar22;
    }
    if ((int)uVar22 < 5) goto LAB_14000152e;
  }
  local_50 = local_50 * uVar20;
  local_4c = (iVar19 * iVar19 + uVar21) * 3;
  uVar21 = 0xfa;
  if ((uint)(iVar24 * 100) < 0xfa) {
    uVar21 = iVar24 * 100;
  }
  local_b0 = 0x32;
  if (0 < iVar24) {
    local_b0 = uVar21;
  }
  iVar19 = iVar13;
  if (iVar13 < iVar24) {
    iVar19 = iVar24;
  }
  iVar14 = 0;
  uVar9 = uVar9 & 0xffffffff;
  local_b8 = iVar13;
  do {
    iVar13 = FUN_140001a20((int)uVar9,uVar11,uVar8,uVar18);
    iVar14 = iVar14 + iVar13;
    uVar21 = (int)uVar9 + 1;
    uVar9 = (ulonglong)uVar21;
  } while (iVar19 + 1U != uVar21);
  iVar19 = FUN_140001a20(iVar24 * 200 + 0x68,uVar11,uVar8,uVar18);
  lVar4 = -1;
  if (-1 < (int)uVar20) {
    lVar4 = (ulonglong)uVar20 * 4;
  }
  pvVar5 = (void *)FUN_140004cd0(lVar4,uVar11,uVar8,uVar18);
  if ((int)uVar20 < 1) {
    iVar13 = 0;
  }
  else {
    uVar9 = (ulonglong)(uVar20 & 3);
    if (3 < uVar20) {
      uVar8 = (ulonglong)(uVar20 & 0x7ffffffc);
      uVar11 = 0;
      do {
        iVar13 = (int)uVar11;
        *(int *)((longlong)pvVar5 + uVar11 * 4) = iVar13 * iVar13;
        *(int *)((longlong)pvVar5 + uVar11 * 4 + 4) = (iVar13 + 1) * (iVar13 + 1);
        *(int *)((longlong)pvVar5 + uVar11 * 4 + 8) = (iVar13 + 2) * (iVar13 + 2);
        uVar21 = (iVar13 + 3) * (iVar13 + 3);
        uVar18 = (ulonglong)uVar21;
        *(uint *)((longlong)pvVar5 + uVar11 * 4 + 0xc) = uVar21;
        uVar11 = uVar11 + 4;
        if (uVar8 == uVar11) goto joined_r0x00014000165e;
      } while( true );
    }
    uVar11 = 0;
    do {
      uVar21 = (int)uVar11 * (int)uVar11;
      uVar8 = (ulonglong)uVar21;
      *(uint *)((longlong)pvVar5 + uVar11 * 4) = uVar21;
      uVar11 = uVar11 + 1;
      uVar9 = uVar9 - 1;
joined_r0x00014000165e:
    } while (uVar9 != 0);
    if (uVar20 < 8) {
      uVar9 = 0;
      iVar13 = 0;
    }
    else {
      uVar9 = (ulonglong)(uVar20 & 0x7ffffff8);
      iVar13 = 0;
      iVar25 = 0;
      iVar26 = 0;
      iVar27 = 0;
      uVar11 = 0;
      iVar28 = 0;
      iVar29 = 0;
      iVar30 = 0;
      iVar31 = 0;
      do {
        piVar12 = (int *)((longlong)pvVar5 + uVar11 * 4);
        iVar28 = iVar28 + *piVar12;
        iVar29 = iVar29 + piVar12[1];
        iVar30 = iVar30 + piVar12[2];
        iVar31 = iVar31 + piVar12[3];
        piVar12 = (int *)((longlong)pvVar5 + uVar11 * 4 + 0x10);
        iVar13 = iVar13 + *piVar12;
        iVar25 = iVar25 + piVar12[1];
        iVar26 = iVar26 + piVar12[2];
        iVar27 = iVar27 + piVar12[3];
        uVar11 = uVar11 + 8;
      } while (uVar9 != uVar11);
      iVar13 = iVar27 + iVar31 + iVar25 + iVar29 + iVar26 + iVar30 + iVar13 + iVar28;
      if ((uVar20 & 0x7ffffff8) == uVar20) goto LAB_1400016ed;
    }
    do {
      iVar13 = iVar13 + *(int *)((longlong)pvVar5 + uVar9 * 4);
      uVar9 = uVar9 + 1;
    } while (uVar20 != uVar9);
  }
LAB_1400016ed:
  FUN_140004d40(pvVar5);
  puVar6 = (undefined8 *)FUN_140004c30(0x28,uVar11,uVar8,uVar18);
  puVar6[1] = "gadget";
  local_a8 = iVar24 * 7;
  *(int *)(puVar6 + 4) = local_a8;
  local_a4 = iVar24 * 2 + 5;
  *(int *)(puVar6 + 3) = local_a4;
  local_41 = 0 < iVar24;
  *puVar6 = &PTR_FUN_1400552c8;
  puVar6[2] = &PTR_FUN_1400552f8;
  *(undefined4 *)((longlong)puVar6 + 0x1c) = 0xffffffff;
  local_ac = iVar19;
  FUN_140004d10(puVar6);
  local_d8 = (undefined1  [16])0x0;
  local_c8 = (int *)0x0;
  iVar19 = 0;
  if (-4 < iVar24) {
    if ((int)uVar20 < 1) {
      uVar20 = 0;
    }
    iVar19 = uVar20 + 1;
    iVar24 = 0;
    piVar12 = (int *)0x0;
    do {
      local_f0 = piVar12;
      local_bc = iVar24;
      local_88 = (undefined1  [8])&local_f0;
      local_80 = &local_bc;
      local_78 = (undefined8 *)local_d8;
      if (piVar12 < local_c8) {
        *piVar12 = iVar24;
        local_d8._8_8_ = piVar12 + 1;
      }
      else {
        FUN_140001df0((undefined8 *)local_88,piVar12,uVar8,uVar18);
        local_d8._8_8_ = local_f0;
      }
      iVar24 = iVar24 + 5;
      iVar19 = iVar19 + -1;
      piVar12 = (int *)local_d8._8_8_;
    } while (iVar19 != 0);
    iVar24 = (int)local_58;
    if (local_d8._8_8_ - local_d8._0_8_ == 0) {
      iVar19 = 0;
      if ((int *)local_d8._8_8_ == (int *)0x0) goto LAB_140001912;
    }
    else {
      uVar18 = (longlong)(local_d8._8_8_ - local_d8._0_8_) >> 2;
      if (7 < uVar18) {
        uVar11 = uVar18 & 0xfffffffffffffff8;
        iVar19 = 0;
        iVar25 = 0;
        iVar26 = 0;
        iVar27 = 0;
        uVar9 = 0;
        iVar28 = 0;
        iVar29 = 0;
        iVar30 = 0;
        iVar31 = 0;
        do {
          piVar12 = (int *)(local_d8._0_8_ + uVar9 * 4);
          iVar28 = iVar28 + *piVar12;
          iVar29 = iVar29 + piVar12[1];
          iVar30 = iVar30 + piVar12[2];
          iVar31 = iVar31 + piVar12[3];
          piVar12 = (int *)(local_d8._0_8_ + uVar9 * 4 + 0x10);
          iVar19 = iVar19 + *piVar12;
          iVar25 = iVar25 + piVar12[1];
          iVar26 = iVar26 + piVar12[2];
          iVar27 = iVar27 + piVar12[3];
          uVar9 = uVar9 + 8;
        } while (uVar11 != uVar9);
        iVar19 = iVar27 + iVar31 + iVar25 + iVar29 + iVar26 + iVar30 + iVar19 + iVar28;
        goto LAB_140001904;
      }
      uVar11 = 0;
      iVar19 = 0;
      do {
        iVar19 = iVar19 + *(int *)(local_d8._0_8_ + uVar11 * 4);
        uVar11 = uVar11 + 1;
LAB_140001904:
      } while (uVar18 != uVar11);
    }
    local_d8._8_8_ = local_d8._0_8_;
    FUN_140004d10((void *)local_d8._0_8_);
  }
LAB_140001912:
  local_4c = local_4c + local_50;
  if ((local_a0 & 1) == 0) {
    local_98 = (uint)(local_a0 >> 1);
    puVar23 = &local_9f;
  }
  else {
    puVar23 = local_90;
  }
  uVar7 = (int)uVar16 + uVar7 + local_48 +
          iVar24 * 0x1f + local_4c + (local_b8 + iVar24 + (int)local_e8 * 3) * (int)local_e8 +
          local_5c + local_60 + iVar14 + local_b4 + iVar19 + iVar13 + local_ac + local_98 +
          (int)local_e0 + local_a8 + (uint)local_41 * 2 + local_a4 +
          local_6c + local_b0 + local_64 + local_68 + 0x441;
  FUN_140002c60("%s total=%d live=%d\n",puVar23,(ulonglong)uVar7,(ulonglong)DAT_14006f220);
  if ((local_a0 & 1) != 0) {
    FUN_140004d10(local_90);
  }
  DAT_14006f220 = DAT_14006f220 - 2;
  return uVar7 & 0x7f;
}

