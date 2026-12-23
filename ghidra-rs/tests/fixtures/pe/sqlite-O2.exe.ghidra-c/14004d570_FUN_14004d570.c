
ulonglong FUN_14004d570(ulonglong *param_1)

{
  longlong lVar1;
  bool bVar2;
  uint uVar3;
  int iVar4;
  ulonglong uVar5;
  longlong lVar6;
  longlong lVar7;
  ulonglong uVar8;
  longlong lVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  longlong *plVar13;
  ulonglong uVar14;
  int iVar15;
  int iVar16;
  uint uVar17;
  uint uVar18;
  longlong *plVar19;
  uint local_b4;
  longlong local_b0;
  longlong local_a8;
  ulonglong local_a0;
  ulonglong local_98;
  longlong local_90;
  byte local_82 [10];
  ulonglong *local_78;
  longlong *local_70;
  longlong *local_68;
  uint local_5c;
  longlong local_58;
  longlong *local_50;
  int local_44;
  
  local_98 = 0;
  if ((longlong)*param_1 < (longlong)param_1[1]) goto LAB_14004d59f;
  plVar19 = (longlong *)param_1[9];
  if (plVar19 != (longlong *)0x0) {
    uVar5 = plVar19[2];
    local_a8 = plVar19[1];
    local_68 = (longlong *)plVar19[7];
    uVar10 = *(uint *)(*(longlong *)(*plVar19 + 0x10) + 0xc);
    uVar14 = (ulonglong)(int)uVar10;
    local_50 = plVar19;
    local_58 = FUN_140002c10(uVar14);
    if (local_58 == 0) {
      uVar10 = 0;
      uVar3 = 7;
      uVar14 = 0;
      lVar9 = 0;
      local_68 = (longlong *)0x0;
    }
    else {
      if ((uVar5 | uVar14) >> 0x20 == 0) {
        uVar14 = (uVar5 & 0xffffffff) % (ulonglong)uVar10;
      }
      else {
        uVar14 = (longlong)uVar5 % (longlong)uVar14;
      }
      lVar9 = uVar5 - uVar14;
      uVar3 = 0;
    }
    local_70 = local_50 + 7;
    local_90 = (longlong)(int)uVar10;
    local_44 = (int)uVar14;
    plVar19 = local_50;
    local_a0 = uVar5;
    local_78 = param_1;
    do {
      iVar4 = (int)uVar14;
      lVar6 = *(longlong *)(local_a8 + 0x18);
      lVar7 = (longlong)*(int *)(*(longlong *)(local_a8 + 0x10) + 4) * 0x50;
      if (*(longlong *)(lVar6 + 0x18 + lVar7) == 0) {
LAB_14004d881:
        uVar18 = 0;
        break;
      }
      lVar1 = lVar6 + lVar7;
      uVar18 = *(uint *)(lVar6 + 0x14 + lVar7);
      uVar8 = (ulonglong)(int)uVar18;
      lVar6 = iVar4 + lVar9 + uVar8;
      uVar5 = uVar8;
      do {
        uVar5 = uVar5 >> 7;
        lVar6 = lVar6 + 1;
      } while (uVar5 != 0);
      if ((longlong)((longlong)(int)plVar19[3] + local_a0) < lVar6) goto LAB_14004d881;
      local_b0 = lVar1;
      local_5c = uVar18;
      if (uVar18 < 0x80) {
        iVar4 = 1;
        local_82[0] = (byte)uVar18;
        iVar15 = iVar4;
LAB_14004d785:
        do {
          lVar6 = local_58;
          if (uVar3 != 0) break;
          iVar16 = (int)uVar14;
          iVar11 = uVar10 - iVar16;
          if (iVar4 < (int)(uVar10 - iVar16)) {
            iVar11 = iVar4;
          }
          FUN_1400d2d90((undefined8 *)(local_58 + iVar16),
                        (undefined8 *)(local_82 + (iVar15 - iVar4)),(longlong)iVar11);
          uVar14 = (ulonglong)(uint)(iVar16 + iVar11);
          uVar3 = 0;
          if (iVar16 + iVar11 == uVar10) {
            uVar3 = (**(code **)(*local_68 + 0x18))
                              (local_68,lVar6 + local_44,uVar10 - local_44,local_44 + lVar9);
            lVar9 = lVar9 + local_90;
            local_44 = 0;
            uVar14 = 0;
          }
          iVar16 = iVar4 - iVar11;
          bVar2 = iVar11 <= iVar4;
          iVar4 = iVar16;
        } while (iVar16 != 0 && bVar2);
      }
      else {
        if (uVar18 < 0x4000) {
          local_82[0] = (byte)(uVar18 >> 7) | 0x80;
          local_82[1] = (byte)uVar18 & 0x7f;
          iVar4 = 2;
          iVar15 = iVar4;
          goto LAB_14004d785;
        }
        uVar5 = FUN_140046070(local_82,uVar8);
        iVar4 = (int)uVar5;
        iVar15 = iVar4;
        if (0 < iVar4) goto LAB_14004d785;
      }
      if (0 < (int)local_5c) {
        lVar6 = *(longlong *)(local_b0 + 0x28);
        uVar18 = local_5c;
        do {
          lVar7 = local_58;
          if (uVar3 != 0) break;
          iVar4 = (int)uVar14;
          uVar12 = uVar10 - iVar4;
          if ((int)uVar18 < (int)(uVar10 - iVar4)) {
            uVar12 = uVar18;
          }
          FUN_1400d2d90((undefined8 *)(local_58 + iVar4),
                        (undefined8 *)((int)(local_5c - uVar18) + lVar6),(longlong)(int)uVar12);
          uVar14 = (ulonglong)(iVar4 + uVar12);
          uVar3 = 0;
          if (iVar4 + uVar12 == uVar10) {
            uVar3 = (**(code **)(*local_68 + 0x18))
                              (local_68,lVar7 + local_44,uVar10 - local_44,local_44 + lVar9);
            lVar9 = lVar9 + local_90;
            local_44 = 0;
            uVar14 = 0;
          }
          uVar17 = uVar18 - uVar12;
          bVar2 = (int)uVar12 <= (int)uVar18;
          uVar18 = uVar17;
        } while (uVar17 != 0 && bVar2);
      }
      plVar19 = local_50;
      iVar4 = (int)uVar14;
      uVar5 = FUN_14004dc20((int *)local_50[1],&local_b4);
      uVar18 = (uint)uVar5;
    } while (uVar18 == 0);
    param_1 = local_78;
    plVar13 = local_70;
    if (uVar3 == 0) {
      if (local_58 != 0) {
        uVar3 = 0;
        if (iVar4 - local_44 != 0 && local_44 <= iVar4) {
          uVar3 = (**(code **)(*local_68 + 0x18))
                            (local_68,local_58 + local_44,iVar4 - local_44,local_44 + lVar9);
        }
        plVar19[8] = lVar9 + iVar4;
        goto LAB_14004d8ea;
      }
      plVar19[8] = lVar9 + iVar4;
      uVar3 = 0;
    }
    else {
      plVar19[8] = lVar9 + iVar4;
      if (local_58 != 0) {
LAB_14004d8ea:
        lVar9 = local_58;
        plVar13 = local_70;
        param_1 = local_78;
        if (DAT_14011ca28 != 0) {
          iVar4 = (*DAT_14011ca60)(local_58);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(lVar9);
      }
    }
    if (uVar18 != 0) {
      uVar3 = uVar18;
    }
    lVar9 = plVar13[1];
    local_50[5] = *plVar13;
    local_50[6] = lVar9;
    if (local_50[6] == local_50[2]) {
      *(undefined4 *)((longlong)local_50 + 0x1c) = 1;
    }
    if (uVar3 != 0) goto LAB_14004d956;
    if (*(int *)((longlong)local_50 + 0x1c) == 0) {
      uVar5 = FUN_14004d350(*local_50,param_1,local_50 + 5,local_50[2]);
      if ((int)uVar5 != 0) {
        return uVar5;
      }
LAB_14004d59f:
      uVar5 = FUN_14004d4b0(param_1,&local_98);
      if ((int)uVar5 == 0) {
        *(int *)((longlong)param_1 + 0x14) = (int)local_98;
        uVar5 = FUN_14004da80(param_1,(int)local_98,param_1 + 5);
        return uVar5;
      }
      return uVar5;
    }
  }
  uVar3 = 0;
LAB_14004d956:
  uVar5 = param_1[4];
  if (uVar5 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar4 = (*DAT_14011ca60)(uVar5);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(uVar5);
  }
  uVar5 = param_1[6];
  if (uVar5 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar4 = (*DAT_14011ca60)(uVar5);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(uVar5);
  }
  if (param_1[8] != 0) {
    (**(code **)(*(longlong *)param_1[3] + 0x90))((longlong *)param_1[3],0);
  }
  uVar5 = param_1[9];
  if (uVar5 != 0) {
    FUN_140031f10(*(int **)(uVar5 + 8));
    if (DAT_14011ca28 != 0) {
      iVar4 = (*DAT_14011ca60)(uVar5);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(uVar5);
  }
  param_1[8] = 0;
  param_1[9] = 0;
  param_1[6] = 0;
  param_1[7] = 0;
  param_1[4] = 0;
  param_1[5] = 0;
  param_1[2] = 0;
  param_1[3] = 0;
  *param_1 = 0;
  param_1[1] = 0;
  return (ulonglong)uVar3;
}

