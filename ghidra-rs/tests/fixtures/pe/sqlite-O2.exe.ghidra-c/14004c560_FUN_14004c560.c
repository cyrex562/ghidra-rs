
ulonglong FUN_14004c560(longlong param_1)

{
  undefined8 *puVar1;
  uint uVar2;
  longlong *plVar3;
  uint *puVar4;
  bool bVar5;
  uint *puVar6;
  undefined1 uVar7;
  int iVar8;
  int iVar9;
  undefined7 extraout_var;
  longlong lVar10;
  undefined4 extraout_var_00;
  ulonglong uVar11;
  ulonglong uVar12;
  longlong *plVar13;
  ulonglong uVar14;
  uint uVar15;
  int iVar16;
  int iVar17;
  ulonglong uVar18;
  longlong lVar19;
  longlong local_90;
  undefined8 *local_88;
  undefined4 local_7c;
  longlong local_78;
  uint *local_70;
  longlong local_68;
  longlong *local_60;
  ulonglong local_58 [2];
  ulonglong local_48;
  
  *(undefined1 *)(param_1 + 0x58) = 1;
  plVar13 = *(longlong **)(param_1 + 0xa8);
  plVar3 = *(longlong **)(*(longlong *)(param_1 + 0x70) + 0x20);
  if (plVar13 == (longlong *)0x0) {
    iVar9 = FUN_14004ce30(plVar3,0,(undefined8 *)(param_1 + 0xa8));
    if (iVar9 != 0) {
      return CONCAT44(extraout_var_00,iVar9);
    }
    plVar13 = *(longlong **)(param_1 + 0xa8);
  }
  puVar1 = (undefined8 *)(param_1 + 0x38);
  local_58[0] = *(longlong *)(param_1 + 0xb0) + (longlong)*(int *)(param_1 + 0x48) + 9;
  if (((longlong)local_58[0] <= (longlong)(int)plVar3[0x17]) && (2 < *(int *)*plVar13)) {
    local_90 = 0;
    local_7c = 0x1000;
    (**(code **)((int *)*plVar13 + 0x14))(plVar13,6,&local_7c);
    (**(code **)(*plVar13 + 0x50))(plVar13,5,local_58);
    (**(code **)(*plVar13 + 0x88))(plVar13,0,local_58[0] & 0xffffffff,&local_90);
    if (local_90 != 0) {
      (**(code **)(*plVar13 + 0x90))(plVar13,0);
    }
  }
  uVar7 = FUN_14004c220(param_1 + 0x60,puVar1);
  if ((int)CONCAT71(extraout_var,uVar7) != 0) {
    return CONCAT71(extraout_var,uVar7);
  }
  local_60 = *(longlong **)(param_1 + 0xa8);
  uVar15 = *(uint *)(*(longlong *)(param_1 + 0x70) + 0xc);
  uVar11 = *(ulonglong *)(param_1 + 0xb0);
  uVar14 = (ulonglong)(int)uVar15;
  lVar10 = FUN_140002c10(uVar14);
  if (lVar10 == 0) {
    uVar15 = 0;
    uVar11 = 7;
    local_48 = 0;
    lVar19 = 0;
    local_60 = (longlong *)0x0;
  }
  else {
    if ((uVar11 | uVar14) >> 0x20 == 0) {
      local_48 = (uVar11 & 0xffffffff) % (ulonglong)uVar15;
    }
    else {
      local_48 = (longlong)uVar11 % (longlong)uVar14;
    }
    lVar19 = uVar11 - local_48;
    uVar11 = 0;
  }
  *(int *)(param_1 + 0x98) = *(int *)(param_1 + 0x98) + 1;
  uVar2 = *(uint *)(param_1 + 0x48);
  local_78 = (longlong)(int)uVar15;
  local_88 = puVar1;
  local_68 = param_1;
  if ((ulonglong)(longlong)(int)uVar2 < 0x80) {
    local_58[0] = CONCAT71(local_58[0]._1_7_,(char)uVar2);
    iVar9 = 1;
  }
  else if (uVar2 < 0x4000) {
    local_58[0] = CONCAT62(local_58[0]._2_6_,CONCAT11((char)uVar2,(char)(uVar2 >> 7))) &
                  0xffffffffffff7fff | 0x80;
    iVar9 = 2;
  }
  else {
    uVar14 = FUN_140046070((byte *)local_58,(longlong)(int)uVar2);
    iVar9 = (int)uVar14;
    if (iVar9 < 1) {
      uVar14 = local_48;
      goto LAB_14004c7ae;
    }
  }
  uVar14 = local_48;
  iVar8 = iVar9;
  do {
    if ((int)uVar11 != 0) break;
    iVar17 = (int)uVar14;
    iVar16 = uVar15 - iVar17;
    if (iVar8 < (int)(uVar15 - iVar17)) {
      iVar16 = iVar8;
    }
    FUN_1400d2d90((undefined8 *)(lVar10 + iVar17),
                  (undefined8 *)((longlong)local_58 + (longlong)(iVar9 - iVar8)),(longlong)iVar16);
    uVar14 = (ulonglong)(uint)(iVar17 + iVar16);
    uVar11 = 0;
    if (iVar17 + iVar16 == uVar15) {
      uVar11 = (**(code **)(*local_60 + 0x18))
                         (local_60,lVar10 + (int)local_48,uVar15 - (int)local_48,
                          (int)local_48 + lVar19);
      lVar19 = lVar19 + local_78;
      local_48 = 0;
      uVar14 = 0;
    }
    iVar17 = iVar8 - iVar16;
    bVar5 = iVar16 <= iVar8;
    iVar8 = iVar17;
  } while (iVar17 != 0 && bVar5);
LAB_14004c7ae:
  iVar9 = (int)uVar14;
  puVar4 = (uint *)*local_88;
  puVar6 = local_70;
  uVar12 = local_58[0];
  do {
    local_70 = puVar4;
    local_58[0] = uVar12;
    if (local_70 == (uint *)0x0) {
      *local_88 = 0;
      local_70 = puVar6;
      if ((int)uVar11 == 0) {
        if (lVar10 == 0) {
          *(longlong *)(local_68 + 0xb0) = lVar19 + iVar9;
          return 0;
        }
        uVar11 = 0;
        iVar8 = (int)local_48;
        if (iVar9 - iVar8 != 0 && iVar8 <= iVar9) {
          uVar11 = (**(code **)(*local_60 + 0x18))
                             (local_60,lVar10 + iVar8,iVar9 - iVar8,iVar8 + lVar19);
        }
        *(longlong *)(local_68 + 0xb0) = lVar19 + iVar9;
      }
      else {
        *(longlong *)(local_68 + 0xb0) = lVar19 + iVar9;
        if (lVar10 == 0) {
          return uVar11;
        }
      }
      if (DAT_14011ca28 != 0) {
        iVar9 = (*DAT_14011ca60)(lVar10);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar9;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(lVar10);
      return uVar11 & 0xffffffff;
    }
    puVar4 = *(uint **)(local_70 + 2);
    uVar2 = *local_70;
    uVar18 = (ulonglong)(int)uVar2;
    local_58[0]._1_7_ = (undefined7)(uVar12 >> 8);
    if (uVar18 < 0x80) {
      local_58[0] = CONCAT71(local_58[0]._1_7_,(char)uVar2);
      iVar9 = 1;
      iVar8 = iVar9;
LAB_14004c8d5:
      do {
        if ((int)uVar11 != 0) break;
        iVar17 = (int)uVar14;
        iVar16 = uVar15 - iVar17;
        if (iVar9 < (int)(uVar15 - iVar17)) {
          iVar16 = iVar9;
        }
        FUN_1400d2d90((undefined8 *)(lVar10 + iVar17),
                      (undefined8 *)((longlong)local_58 + (longlong)(iVar8 - iVar9)),
                      (longlong)iVar16);
        uVar14 = (ulonglong)(uint)(iVar17 + iVar16);
        uVar11 = 0;
        if (iVar17 + iVar16 == uVar15) {
          uVar11 = (**(code **)(*local_60 + 0x18))
                             (local_60,lVar10 + (int)local_48,uVar15 - (int)local_48,
                              (int)local_48 + lVar19);
          lVar19 = lVar19 + local_78;
          local_48 = 0;
          uVar14 = 0;
        }
        iVar17 = iVar9 - iVar16;
        bVar5 = iVar16 <= iVar9;
        iVar9 = iVar17;
      } while (iVar17 != 0 && bVar5);
      uVar2 = *local_70;
      uVar18 = (ulonglong)uVar2;
      puVar6 = local_70;
    }
    else {
      if (uVar2 < 0x4000) {
        local_58[0]._2_6_ = (undefined6)(uVar12 >> 0x10);
        local_58[0] = CONCAT62(local_58[0]._2_6_,CONCAT11((char)uVar2,(char)(uVar2 >> 7))) &
                      0xffffffffffff7fff | 0x80;
        iVar9 = 2;
        iVar8 = iVar9;
        goto LAB_14004c8d5;
      }
      uVar11 = uVar11 & 0xffffffff;
      uVar12 = FUN_140046070((byte *)local_58,uVar18);
      iVar9 = (int)uVar12;
      iVar8 = iVar9;
      puVar6 = local_70;
      if (0 < iVar9) goto LAB_14004c8d5;
    }
    local_70 = puVar6;
    if (0 < (int)uVar2) {
      uVar12 = uVar18 & 0xffffffff;
      do {
        if ((int)uVar11 != 0) break;
        iVar16 = (int)uVar14;
        iVar8 = (int)uVar12;
        iVar9 = uVar15 - iVar16;
        if (iVar8 < (int)(uVar15 - iVar16)) {
          iVar9 = iVar8;
        }
        FUN_1400d2d90((undefined8 *)(lVar10 + iVar16),
                      (undefined8 *)((longlong)puVar6 + (longlong)((int)uVar18 - iVar8) + 0x10),
                      (longlong)iVar9);
        uVar14 = (ulonglong)(uint)(iVar16 + iVar9);
        uVar11 = 0;
        if (iVar16 + iVar9 == uVar15) {
          uVar11 = (**(code **)(*local_60 + 0x18))
                             (local_60,lVar10 + (int)local_48,uVar15 - (int)local_48,
                              (int)local_48 + lVar19);
          lVar19 = lVar19 + local_78;
          local_48 = 0;
          uVar14 = 0;
        }
        uVar12 = (ulonglong)(uint)(iVar8 - iVar9);
      } while (iVar8 - iVar9 != 0 && iVar9 <= iVar8);
    }
    puVar6 = local_70;
    iVar9 = (int)uVar14;
    uVar12 = local_58[0];
    if (*(longlong *)(local_68 + 0x40) == 0) {
      uVar11 = uVar11 & 0xffffffff;
      if (DAT_14011ca28 != 0) {
        iVar8 = (*DAT_14011ca60)(local_70);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar6);
      puVar6 = local_70;
      uVar12 = local_58[0];
    }
  } while( true );
}

