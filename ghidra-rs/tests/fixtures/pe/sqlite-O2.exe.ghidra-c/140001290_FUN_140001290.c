
undefined4 FUN_140001290(longlong param_1,uint param_2,uint *param_3,int *param_4,int param_5)

{
  int *piVar1;
  ushort uVar2;
  longlong lVar3;
  longlong lVar4;
  ulonglong *puVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  ulonglong uVar9;
  uint uVar10;
  uint uVar11;
  ulonglong uVar12;
  longlong *plVar13;
  int iVar14;
  undefined8 *puVar15;
  longlong *plVar16;
  longlong *plVar17;
  longlong *plVar18;
  longlong lVar19;
  longlong *plVar20;
  longlong *plVar21;
  longlong lVar22;
  uint local_54;
  int *local_50;
  uint local_44;
  
  if (0xc < param_2) {
    return 1;
  }
  uVar9 = (ulonglong)param_2;
  local_50 = param_4;
  switch(uVar9) {
  case 0:
    plVar16 = *(longlong **)(param_1 + 0x1c0);
    iVar8 = 0;
    if (plVar16 != (longlong *)0x0) {
      plVar13 = plVar16;
      do {
        plVar13 = (longlong *)*plVar13;
        iVar8 = iVar8 + 1;
      } while (plVar13 != (longlong *)0x0);
    }
    plVar13 = *(longlong **)(param_1 + 0x1c8);
    iVar6 = -1;
    if (plVar13 != (longlong *)0x0) {
      plVar17 = plVar13;
      do {
        plVar17 = (longlong *)*plVar17;
        iVar6 = iVar6 + 1;
      } while (plVar17 != (longlong *)0x0);
    }
    plVar17 = *(longlong **)(param_1 + 0x1d0);
    iVar7 = 0;
    if (plVar17 != (longlong *)0x0) {
      plVar20 = plVar17;
      do {
        plVar20 = (longlong *)*plVar20;
        iVar7 = iVar7 + 1;
      } while (plVar20 != (longlong *)0x0);
    }
    plVar20 = *(longlong **)(param_1 + 0x1d8);
    iVar14 = -1;
    if (plVar20 != (longlong *)0x0) {
      plVar21 = plVar20;
      do {
        plVar21 = (longlong *)*plVar21;
        iVar14 = iVar14 + 1;
      } while (plVar21 != (longlong *)0x0);
    }
    if (param_4 != (int *)0x0) {
      *param_4 = *(int *)(param_1 + 0x1ac) - (iVar7 + iVar8);
    }
    *param_3 = (*(int *)(param_1 + 0x1ac) - (iVar6 + iVar7 + iVar8 + iVar14)) - 2;
    if (param_5 != 0) {
      if (plVar13 != (longlong *)0x0) {
        plVar21 = plVar13;
        do {
          plVar18 = plVar21;
          plVar21 = (longlong *)*plVar18;
        } while (plVar21 != (longlong *)0x0);
        *plVar18 = (longlong)plVar16;
        *(longlong **)(param_1 + 0x1c0) = plVar13;
        *(undefined8 *)(param_1 + 0x1c8) = 0;
      }
      if (plVar20 != (longlong *)0x0) {
        plVar16 = plVar20;
        do {
          plVar13 = plVar16;
          plVar16 = (longlong *)*plVar13;
        } while (plVar16 != (longlong *)0x0);
        *plVar13 = (longlong)plVar17;
        *(longlong **)(param_1 + 0x1d0) = plVar20;
        *(undefined8 *)(param_1 + 0x1d8) = 0;
      }
    }
    break;
  case 1:
  case 0xb:
    uVar10 = *(uint *)(param_1 + 0x28);
    uVar9 = (ulonglong)(int)uVar10;
    uVar11 = 0;
    if (0 < (longlong)uVar9) {
      lVar19 = *(longlong *)(param_1 + 0x20);
      if (uVar10 == 1) {
        uVar12 = 0;
LAB_14000168a:
        puVar15 = *(undefined8 **)(lVar19 + 8 + uVar12 * 0x20);
        if (puVar15 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar15[1] + 8) = *puVar15;
        }
      }
      else {
        plVar16 = (longlong *)(lVar19 + 0x28);
        uVar12 = 0;
        do {
          puVar15 = (undefined8 *)plVar16[-4];
          if (puVar15 != (undefined8 *)0x0) {
            *(undefined8 *)(puVar15[1] + 8) = *puVar15;
          }
          puVar15 = (undefined8 *)*plVar16;
          if (puVar15 != (undefined8 *)0x0) {
            *(undefined8 *)(puVar15[1] + 8) = *puVar15;
          }
          uVar12 = uVar12 + 2;
          plVar16 = plVar16 + 8;
        } while ((uVar10 & 0x7ffffffe) != uVar12);
        if ((uVar9 & 1) != 0) goto LAB_14000168a;
      }
      uVar11 = 0;
      lVar19 = 8;
      lVar22 = 0;
      do {
        lVar3 = *(longlong *)(*(longlong *)(param_1 + 0x20) + lVar19);
        if (lVar3 != 0) {
          lVar4 = **(longlong **)(lVar3 + 8);
          iVar8 = *(int *)(lVar4 + 0xc0);
          uVar2 = *(ushort *)(lVar4 + 0xb0);
          iVar6 = (*DAT_14011cb00)(*(undefined8 *)(*(longlong *)(lVar4 + 0x118) + 0x40));
          iVar7 = (*DAT_14011ca60)(lVar4);
          iVar8 = iVar7 + iVar6 * (iVar8 + (uint)uVar2 + 0x70) + *(int *)(lVar4 + 0xc0);
          if (param_2 == 0xb) {
            iVar8 = iVar8 / *(int *)(*(longlong *)(lVar3 + 8) + 0x68);
          }
          uVar11 = uVar11 + iVar8;
          uVar9 = (ulonglong)*(uint *)(param_1 + 0x28);
        }
        lVar22 = lVar22 + 1;
        lVar19 = lVar19 + 0x20;
      } while (lVar22 < (int)uVar9);
    }
    *param_3 = uVar11;
    *local_50 = 0;
    break;
  case 2:
    local_44 = 0;
    uVar10 = *(uint *)(param_1 + 0x28);
    if ((int)uVar10 < 1) {
      local_44 = 0;
    }
    else {
      lVar19 = *(longlong *)(param_1 + 0x20);
      if (uVar10 == 1) {
        uVar9 = 0;
LAB_1400017cb:
        puVar15 = *(undefined8 **)(lVar19 + 8 + uVar9 * 0x20);
        if (puVar15 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar15[1] + 8) = *puVar15;
        }
      }
      else {
        plVar16 = (longlong *)(lVar19 + 0x28);
        uVar9 = 0;
        do {
          puVar15 = (undefined8 *)plVar16[-4];
          if (puVar15 != (undefined8 *)0x0) {
            *(undefined8 *)(puVar15[1] + 8) = *puVar15;
          }
          puVar15 = (undefined8 *)*plVar16;
          if (puVar15 != (undefined8 *)0x0) {
            *(undefined8 *)(puVar15[1] + 8) = *puVar15;
          }
          uVar9 = uVar9 + 2;
          plVar16 = plVar16 + 8;
        } while ((uVar10 & 0x7ffffffe) != uVar9);
        if ((uVar10 & 1) != 0) goto LAB_1400017cb;
      }
      *(uint **)(param_1 + 0x300) = &local_44;
      lVar19 = 0;
      do {
        lVar22 = *(longlong *)(*(longlong *)(param_1 + 0x20) + 0x18 + lVar19 * 0x20);
        if (lVar22 != 0) {
          iVar8 = (*DAT_14011ca68)(0x20);
          local_44 = (*(int *)(lVar22 + 0x3c) + *(int *)(lVar22 + 0xc) + *(int *)(lVar22 + 0x24) +
                     *(int *)(lVar22 + 0x54)) * iVar8 + local_44;
          iVar6 = 0;
          iVar8 = 0;
          if (*(longlong *)(lVar22 + 0x18) != 0) {
            iVar8 = (*DAT_14011ca60)();
          }
          local_44 = local_44 + iVar8;
          if (*(longlong *)(lVar22 + 0x48) != 0) {
            iVar6 = (*DAT_14011ca60)();
          }
          local_44 = local_44 + iVar6;
          iVar6 = 0;
          iVar8 = 0;
          if (*(longlong *)(lVar22 + 0x30) != 0) {
            iVar8 = (*DAT_14011ca60)();
          }
          local_44 = local_44 + iVar8;
          if (*(longlong *)(lVar22 + 0x60) != 0) {
            iVar6 = (*DAT_14011ca60)();
          }
          local_44 = local_44 + iVar6;
          for (puVar15 = *(undefined8 **)(lVar22 + 0x40); puVar15 != (undefined8 *)0x0;
              puVar15 = (undefined8 *)*puVar15) {
            FUN_140001980(param_1,(ulonglong *)puVar15[2]);
          }
          for (puVar15 = *(undefined8 **)(lVar22 + 0x10); puVar15 != (undefined8 *)0x0;
              puVar15 = (undefined8 *)*puVar15) {
            puVar5 = (ulonglong *)puVar15[2];
            if (puVar5 != (ulonglong *)0x0) {
              if (*(longlong *)(param_1 + 0x300) == 0) {
                piVar1 = (int *)((longlong)puVar5 + 0x2c);
                *piVar1 = *piVar1 + -1;
                if (*piVar1 != 0) goto LAB_1400018f8;
              }
              FUN_140054e50(param_1,puVar5);
            }
LAB_1400018f8:
          }
        }
        lVar19 = lVar19 + 1;
      } while (lVar19 < *(int *)(param_1 + 0x28));
    }
    *(undefined8 *)(param_1 + 0x300) = 0;
    *local_50 = 0;
    goto LAB_14000192f;
  case 3:
    local_54 = 0;
    *(uint **)(param_1 + 0x300) = &local_54;
    puVar15 = *(undefined8 **)(param_1 + 8);
    uVar10 = 0;
    if (puVar15 != (undefined8 *)0x0) {
      do {
        FUN_140001be0(param_1,(longlong)puVar15);
        if (*(longlong *)(param_1 + 0x300) == 0) {
          if (puVar15 < *(undefined8 **)(param_1 + 0x1f0)) {
            if (puVar15 < *(undefined8 **)(param_1 + 0x1e0)) {
              if (puVar15 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140001450;
              *puVar15 = *(undefined8 *)(param_1 + 0x1c8);
              *(undefined8 **)(param_1 + 0x1c8) = puVar15;
            }
            else {
              *puVar15 = *(undefined8 *)(param_1 + 0x1d8);
              *(undefined8 **)(param_1 + 0x1d8) = puVar15;
            }
          }
          else {
LAB_140001450:
            if (DAT_14011ca28 != 0) {
              iVar8 = (*DAT_14011ca60)(puVar15);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(puVar15);
          }
        }
        else {
          FUN_14001cf80(param_1,(ulonglong)puVar15);
        }
        puVar15 = (undefined8 *)puVar15[2];
      } while (puVar15 != (undefined8 *)0x0);
      uVar10 = local_54;
    }
    *(undefined8 *)(param_1 + 0x300) = 0;
    *local_50 = 0;
    *param_3 = uVar10;
    break;
  default:
    *param_3 = 0;
    *param_4 = *(int *)(param_1 + 0x1a0 + uVar9 * 4);
    if (param_5 != 0) {
      *(undefined4 *)(param_1 + 0x1a0 + uVar9 * 4) = 0;
    }
    break;
  case 7:
  case 8:
  case 9:
    goto switchD_1400012ce_caseD_7;
  case 10:
    *param_4 = 0;
    local_44 = 1;
    if (*(longlong *)(param_1 + 0x2f8) < 1) {
      local_44 = (uint)(0 < *(longlong *)(param_1 + 0x2f0));
    }
LAB_14000192f:
    *param_3 = local_44;
    break;
  case 0xc:
    param_2 = 10;
    goto switchD_1400012ce_caseD_7;
  }
  return 0;
switchD_1400012ce_caseD_7:
  iVar8 = *(int *)(param_1 + 0x28);
  uVar10 = 0;
  if (0 < iVar8) {
    plVar16 = (longlong *)(*(longlong *)(param_1 + 0x20) + 8);
    uVar10 = 0;
    lVar19 = 0;
    do {
      if (*plVar16 != 0) {
        lVar22 = **(longlong **)(*plVar16 + 8);
        uVar10 = uVar10 + *(int *)(lVar22 + 0xd4 + (ulonglong)param_2 * 4);
        if (param_5 != 0) {
          *(undefined4 *)(lVar22 + 0xd4 + (ulonglong)param_2 * 4) = 0;
          iVar8 = *(int *)(param_1 + 0x28);
        }
      }
      lVar19 = lVar19 + 1;
      plVar16 = plVar16 + 4;
    } while (lVar19 < iVar8);
  }
  *param_4 = 0;
  *param_3 = uVar10;
  return 0;
}

