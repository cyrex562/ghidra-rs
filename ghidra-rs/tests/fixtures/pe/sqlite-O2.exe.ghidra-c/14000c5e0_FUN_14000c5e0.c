
void FUN_14000c5e0(longlong *param_1)

{
  int *piVar1;
  longlong lVar2;
  longlong *plVar3;
  ulonglong *puVar4;
  undefined8 *puVar5;
  int iVar6;
  longlong *plVar7;
  longlong lVar8;
  longlong lVar9;
  undefined8 *puVar10;
  longlong *plVar11;
  
  if ((*(char *)((longlong)param_1 + 0x6d) != -0x59) || (param_1[1] != 0)) {
    return;
  }
  if (0 < (longlong)(int)param_1[5]) {
    lVar8 = 0;
    do {
      lVar9 = *(longlong *)(param_1[4] + 8 + lVar8);
      if ((lVar9 != 0) && (*(int *)(lVar9 + 0x18) != 0)) {
        return;
      }
      lVar8 = lVar8 + 0x20;
    } while ((longlong)(int)param_1[5] * 0x20 != lVar8);
  }
  FUN_140030c50((longlong)param_1,0);
  FUN_140030e30((longlong)param_1);
  if (0 < (int)param_1[5]) {
    lVar8 = param_1[4];
    if (*(longlong **)(lVar8 + 8) != (longlong *)0x0) {
      FUN_140032110(*(longlong **)(lVar8 + 8));
      *(undefined8 *)(lVar8 + 8) = 0;
      *(undefined8 *)(lVar8 + 0x18) = 0;
    }
    if (1 < (int)param_1[5]) {
      lVar8 = param_1[4];
      plVar7 = *(longlong **)(lVar8 + 0x28);
      if (plVar7 != (longlong *)0x0) {
        FUN_140032110(plVar7);
        *(undefined8 *)(lVar8 + 0x28) = 0;
      }
      if (2 < (int)param_1[5]) {
        lVar9 = 2;
        lVar8 = 0x48;
        do {
          lVar2 = param_1[4];
          if (*(longlong **)(lVar2 + lVar8) != (longlong *)0x0) {
            FUN_140032110(*(longlong **)(lVar2 + lVar8));
            *(undefined8 *)(lVar2 + lVar8) = 0;
            *(undefined8 *)(lVar2 + 0x10 + lVar8) = 0;
          }
          lVar9 = lVar9 + 1;
          lVar8 = lVar8 + 0x20;
        } while (lVar9 < (int)param_1[5]);
      }
    }
  }
  if (*(longlong *)(param_1[4] + 0x38) != 0) {
    FUN_1400437e0(*(longlong *)(param_1[4] + 0x38));
  }
  plVar7 = (longlong *)param_1[0x49];
  if (plVar7 != (longlong *)0x0) {
    param_1[0x49] = 0;
    for (lVar8 = param_1[1]; lVar8 != 0; lVar8 = *(longlong *)(lVar8 + 0x10)) {
      *(uint *)(lVar8 + 0xd0) = *(uint *)(lVar8 + 0xd0) & 0xfffffffc | 1;
    }
    do {
      plVar11 = (longlong *)plVar7[5];
      FUN_140030100(plVar7);
      plVar7 = plVar11;
    } while (plVar11 != (longlong *)0x0);
  }
  FUN_140054c20((longlong)param_1);
  plVar7 = (longlong *)param_1[0x4b];
  if (plVar7 == (longlong *)0x0) {
    puVar10 = (undefined8 *)0x0;
  }
  else {
    do {
      plVar11 = (longlong *)plVar7[2];
      do {
        FUN_1400d0b90((longlong)param_1,(longlong)plVar11);
        plVar3 = (longlong *)plVar11[2];
        if (param_1[0x60] == 0) {
          if (plVar11 < (longlong *)param_1[0x3e]) {
            if (plVar11 < (longlong *)param_1[0x3c]) {
              if (plVar11 < (longlong *)param_1[0x3d]) goto LAB_14000c7e0;
              *plVar11 = param_1[0x39];
              param_1[0x39] = (longlong)plVar11;
            }
            else {
              *plVar11 = param_1[0x3b];
              param_1[0x3b] = (longlong)plVar11;
            }
          }
          else {
LAB_14000c7e0:
            if (DAT_14011ca28 != 0) {
              iVar6 = (*DAT_14011ca60)(plVar11);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)();
          }
        }
        else {
          FUN_14001cf80((longlong)param_1,(ulonglong)plVar11);
        }
        plVar11 = plVar3;
      } while (plVar3 != (longlong *)0x0);
      plVar7 = (longlong *)*plVar7;
    } while (plVar7 != (longlong *)0x0);
    puVar10 = (undefined8 *)param_1[0x4b];
  }
  param_1[0x4b] = 0;
  if (param_1[0x4c] != 0) {
    if (DAT_14011ca28 != 0) {
      iVar6 = (*DAT_14011ca60)(param_1[0x4c]);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)();
  }
  param_1[0x4c] = 0;
  *(undefined4 *)(param_1 + 0x4a) = 0;
  while (puVar10 != (undefined8 *)0x0) {
    puVar5 = (undefined8 *)*puVar10;
    if (DAT_14011ca28 != 0) {
      iVar6 = (*DAT_14011ca60)(puVar10);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)();
    puVar10 = puVar5;
  }
  *(undefined4 *)((longlong)param_1 + 0x254) = 0;
  plVar7 = (longlong *)param_1[0x4e];
  if (plVar7 == (longlong *)0x0) {
    puVar10 = (undefined8 *)0x0;
  }
  else {
    do {
      plVar11 = (longlong *)plVar7[2];
      if ((code *)plVar11[4] != (code *)0x0) {
        (*(code *)plVar11[4])();
      }
      if ((code *)plVar11[9] != (code *)0x0) {
        (*(code *)plVar11[9])();
      }
      if ((code *)plVar11[0xe] != (code *)0x0) {
        (*(code *)plVar11[0xe])();
      }
      if (param_1[0x60] == 0) {
        if (plVar11 < (longlong *)param_1[0x3e]) {
          if (plVar11 < (longlong *)param_1[0x3c]) {
            if (plVar11 < (longlong *)param_1[0x3d]) goto LAB_14000c970;
            *plVar11 = param_1[0x39];
            param_1[0x39] = (longlong)plVar11;
          }
          else {
            *plVar11 = param_1[0x3b];
            param_1[0x3b] = (longlong)plVar11;
          }
        }
        else {
LAB_14000c970:
          if (DAT_14011ca28 != 0) {
            iVar6 = (*DAT_14011ca60)(plVar11);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)();
        }
      }
      else {
        FUN_14001cf80((longlong)param_1,(ulonglong)plVar11);
      }
      plVar7 = (longlong *)*plVar7;
    } while (plVar7 != (longlong *)0x0);
    puVar10 = (undefined8 *)param_1[0x4e];
  }
  param_1[0x4e] = 0;
  if (param_1[0x4f] != 0) {
    if (DAT_14011ca28 != 0) {
      iVar6 = (*DAT_14011ca60)(param_1[0x4f]);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)();
  }
  param_1[0x4f] = 0;
  *(undefined4 *)(param_1 + 0x4d) = 0;
  while (puVar10 != (undefined8 *)0x0) {
    puVar5 = (undefined8 *)*puVar10;
    if (DAT_14011ca28 != 0) {
      iVar6 = (*DAT_14011ca60)(puVar10);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)();
    puVar10 = puVar5;
  }
  *(undefined4 *)((longlong)param_1 + 0x26c) = 0;
  plVar7 = (longlong *)param_1[0x45];
  if (plVar7 == (longlong *)0x0) {
    puVar10 = (undefined8 *)0x0;
  }
  else {
    do {
      puVar10 = (undefined8 *)plVar7[2];
      puVar4 = (ulonglong *)puVar10[5];
      if (puVar4 != (ulonglong *)0x0) {
        *(byte *)((longlong)puVar4 + 0x31) = *(byte *)((longlong)puVar4 + 0x31) | 0x40;
        if (param_1[0x60] == 0) {
          piVar1 = (int *)((longlong)puVar4 + 0x2c);
          *piVar1 = *piVar1 + -1;
          if (*piVar1 == 0) goto LAB_14000ca90;
        }
        else {
LAB_14000ca90:
          FUN_140054e50((longlong)param_1,puVar4);
        }
        puVar10[5] = 0;
      }
      FUN_1400301e0((longlong)param_1,puVar10);
      plVar7 = (longlong *)*plVar7;
    } while (plVar7 != (longlong *)0x0);
    puVar10 = (undefined8 *)param_1[0x45];
  }
  param_1[0x45] = 0;
  if (param_1[0x46] != 0) {
    if (DAT_14011ca28 != 0) {
      iVar6 = (*DAT_14011ca60)(param_1[0x46]);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)();
  }
  param_1[0x46] = 0;
  *(undefined4 *)(param_1 + 0x44) = 0;
  while (puVar10 != (undefined8 *)0x0) {
    puVar5 = (undefined8 *)*puVar10;
    if (DAT_14011ca28 != 0) {
      iVar6 = (*DAT_14011ca60)(puVar10);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)();
    puVar10 = puVar5;
  }
  *(undefined4 *)((longlong)param_1 + 0x224) = 0;
  *(undefined4 *)(param_1 + 10) = 0;
  if (param_1[0x32] == 0) {
    plVar7 = (longlong *)0x0;
  }
  else {
    FUN_140020a40(param_1,0);
    plVar7 = (longlong *)param_1[0x32];
  }
  FUN_14000d600(plVar7);
  *(undefined1 *)((longlong)param_1 + 0x6d) = 0xd5;
  plVar7 = *(longlong **)(param_1[4] + 0x38);
  if (plVar7 != (longlong *)0x0) {
    if (param_1[0x60] == 0) {
      if (plVar7 < (longlong *)param_1[0x3e]) {
        if ((longlong *)param_1[0x3c] <= plVar7) {
          *plVar7 = param_1[0x3b];
          param_1[0x3b] = (longlong)plVar7;
          goto LAB_14000cc4c;
        }
        if ((longlong *)param_1[0x3d] <= plVar7) {
          *plVar7 = param_1[0x39];
          param_1[0x39] = (longlong)plVar7;
          goto LAB_14000cc4c;
        }
      }
      if (DAT_14011ca28 != 0) {
        iVar6 = (*DAT_14011ca60)(plVar7);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(plVar7);
    }
    else {
      FUN_14001cf80((longlong)param_1,(ulonglong)plVar7);
    }
  }
LAB_14000cc4c:
  if ((code *)param_1[0x2a] != (code *)0x0) {
    (*(code *)param_1[0x2a])(param_1[0x29]);
  }
  *(undefined1 *)((longlong)param_1 + 0x6d) = 0xce;
  if (((char)param_1[0x35] != '\0') && (lVar8 = param_1[0x3d], lVar8 != 0)) {
    if (DAT_14011ca28 != 0) {
      iVar6 = (*DAT_14011ca60)(lVar8);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar8);
  }
  if (DAT_14011ca28 != 0) {
    iVar6 = (*DAT_14011ca60)(param_1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x00014000ccd6. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_1);
  return;
}

