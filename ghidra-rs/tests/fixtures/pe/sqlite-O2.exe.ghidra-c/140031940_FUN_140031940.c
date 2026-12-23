
void FUN_140031940(longlong *param_1,char *param_2)

{
  char cVar1;
  undefined8 *puVar2;
  longlong lVar3;
  longlong lVar4;
  longlong *plVar5;
  longlong *plVar6;
  longlong lVar7;
  int iVar8;
  longlong lVar9;
  
  if (param_2 == (char *)0x0) {
    return;
  }
  cVar1 = *param_2;
  if (cVar1 == '\0') {
    lVar3 = *(longlong *)(param_2 + 0x38);
    plVar6 = *(longlong **)(lVar3 + 8);
    if (plVar6 == (longlong *)0x0) {
      return;
    }
    lVar4 = *(longlong *)(lVar3 + 0x20);
    *(longlong *)(plVar6[1] + 8) = *plVar6;
    lVar9 = *(longlong *)(lVar4 + 0x10);
    if (lVar9 == lVar3) {
      *(undefined8 *)(lVar4 + 0x10) = *(undefined8 *)(lVar3 + 0x28);
    }
    else {
      do {
        lVar7 = *(longlong *)(lVar9 + 0x28);
        if (lVar7 == lVar3) {
          *(undefined8 *)(lVar9 + 0x28) = *(undefined8 *)(lVar3 + 0x28);
          break;
        }
        lVar9 = lVar7;
      } while (lVar7 != 0);
    }
    FUN_14002d050(lVar3);
    if ((*(char *)(lVar4 + 0x24) == '\0') && (lVar9 = *(longlong *)(lVar4 + 0x18), lVar9 != 0)) {
      *(undefined8 *)(lVar4 + 0x18) = 0;
      FUN_14002b730(lVar9);
    }
    lVar9 = *(longlong *)(lVar3 + 0x10);
    if (lVar9 != 0) {
      if (DAT_14011ca28 != 0) {
        iVar8 = (*DAT_14011ca60)(lVar9);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(lVar9);
    }
    lVar9 = *(longlong *)(lVar3 + 0x18);
    if (lVar9 != 0) {
      if (DAT_14011ca28 != 0) {
        iVar8 = (*DAT_14011ca60)(lVar9);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(lVar9);
    }
    if (((*(byte *)(lVar4 + 0x20) & 4) != 0) && (*(longlong *)(lVar4 + 0x10) == 0)) {
      FUN_140032110(plVar6);
    }
    *(undefined8 *)(lVar3 + 8) = 0;
    return;
  }
  if (cVar1 == '\x02') {
    plVar5 = (longlong *)**(longlong **)(param_2 + 0x38);
    plVar6 = plVar5 + 1;
    *(int *)plVar6 = (int)*plVar6 + -1;
                    /* WARNING: Could not recover jumptable at 0x000140031a07. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (**(code **)(*plVar5 + 0x38))();
    return;
  }
  if (cVar1 != '\x01') {
    return;
  }
  puVar2 = *(undefined8 **)(param_2 + 0x38);
  if (puVar2 == (undefined8 *)0x0) {
    return;
  }
  lVar3 = *param_1;
  FUN_140031ba0(lVar3,(longlong)puVar2);
  lVar4 = puVar2[8];
  if (lVar4 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(lVar4);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar4);
  }
  if (lVar3 != 0) {
    if (*(longlong *)(lVar3 + 0x300) != 0) {
      FUN_14001cf80(lVar3,(ulonglong)puVar2);
      goto LAB_140031b5b;
    }
    if (puVar2 < *(undefined8 **)(lVar3 + 0x1f0)) {
      if (*(undefined8 **)(lVar3 + 0x1e0) <= puVar2) {
        *puVar2 = *(undefined8 *)(lVar3 + 0x1d8);
        *(undefined8 **)(lVar3 + 0x1d8) = puVar2;
        goto LAB_140031b5b;
      }
      if (*(undefined8 **)(lVar3 + 0x1e8) <= puVar2) {
        *puVar2 = *(undefined8 *)(lVar3 + 0x1c8);
        *(undefined8 **)(lVar3 + 0x1c8) = puVar2;
        goto LAB_140031b5b;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar8 = (*DAT_14011ca60)(puVar2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar2);
LAB_140031b5b:
  param_2[0x38] = '\0';
  param_2[0x39] = '\0';
  param_2[0x3a] = '\0';
  param_2[0x3b] = '\0';
  param_2[0x3c] = '\0';
  param_2[0x3d] = '\0';
  param_2[0x3e] = '\0';
  param_2[0x3f] = '\0';
  return;
}

