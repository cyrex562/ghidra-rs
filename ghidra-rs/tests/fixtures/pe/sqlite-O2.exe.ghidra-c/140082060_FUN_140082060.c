
void FUN_140082060(longlong *param_1,longlong param_2,int param_3)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  uint uVar4;
  longlong *plVar5;
  int iVar6;
  undefined1 *puVar7;
  ulonglong uVar8;
  longlong lVar9;
  short sVar10;
  longlong lVar11;
  
  if ((*(byte *)(param_2 + 0x32) & 1) == 0) {
    plVar5 = *(longlong **)(param_2 + 0x18);
    if (plVar5 == (longlong *)0x0) {
      lVar9 = *param_1;
      plVar5 = (longlong *)FUN_140002c10((longlong)*(short *)(param_2 + 0x36) + 1);
      if (plVar5 == (longlong *)0x0) {
        if (*(char *)(lVar9 + 99) != '\0') {
          return;
        }
        if (*(char *)(lVar9 + 100) != '\0') {
          return;
        }
        *(undefined1 *)(lVar9 + 99) = 1;
        if (0 < *(int *)(lVar9 + 0xe4)) {
          *(undefined4 *)(lVar9 + 0x198) = 1;
        }
        *(int *)(lVar9 + 0x1a0) = *(int *)(lVar9 + 0x1a0) + 1;
        *(undefined2 *)(lVar9 + 0x1a4) = 0;
        if (*(longlong *)(lVar9 + 0x160) == 0) {
          return;
        }
        *(undefined4 *)(*(longlong *)(lVar9 + 0x160) + 0x18) = 7;
        return;
      }
      sVar10 = *(short *)(param_2 + 0x36);
      uVar8 = 0;
      if (0 < sVar10) {
        lVar9 = 0x12;
        lVar11 = 0;
        do {
          if ((*(byte *)(*(longlong *)(param_2 + 8) + lVar9) & 0x20) == 0) {
            iVar6 = (int)uVar8;
            uVar8 = (ulonglong)(iVar6 + 1);
            *(undefined1 *)((longlong)plVar5 + (longlong)iVar6) =
                 *(undefined1 *)(*(longlong *)(param_2 + 8) + -6 + lVar9);
            sVar10 = *(short *)(param_2 + 0x36);
          }
          lVar11 = lVar11 + 1;
          lVar9 = lVar9 + 0x18;
        } while (lVar11 < sVar10);
        uVar8 = (ulonglong)(int)uVar8;
      }
      do {
        *(undefined1 *)((longlong)plVar5 + uVar8) = 0;
        if ((longlong)uVar8 < 1) break;
        lVar9 = uVar8 - 1;
        uVar8 = uVar8 - 1;
      } while (*(char *)((longlong)plVar5 + lVar9) < 'B');
      *(longlong **)(param_2 + 0x18) = plVar5;
    }
    uVar4 = FUN_1400d1d60((longlong)plVar5);
    uVar4 = uVar4 & 0x3fffffff;
    if (uVar4 != 0) {
      if (param_3 == 0) {
        if (*(char *)(*param_1 + 99) == '\0') {
          FUN_1400537b0(param_1,param_1[0x12] + (longlong)(int)param_1[0x13] * 0x18 + -0x18,plVar5,
                        uVar4);
          return;
        }
        FUN_14002fc30(*param_1,uVar4,plVar5);
        return;
      }
      FUN_140073cc0(param_1,0x5e,param_3,uVar4,0,plVar5,uVar4);
    }
  }
  else if (param_3 == 0) {
    if (*(char *)(*param_1 + 99) == '\0') {
      lVar9 = param_1[0x12];
      lVar11 = param_1[0x13];
      *(undefined1 *)(lVar9 + -0x17 + (longlong)(int)lVar11 * 0x18) = 0xfa;
      *(longlong *)(lVar9 + -8 + (longlong)(int)lVar11 * 0x18) = param_2;
      iVar6 = (int)param_1[0x13];
      if (*(char *)(*param_1 + 99) == '\0') {
        puVar7 = (undefined1 *)(param_1[0x12] + (longlong)iVar6 * 0x18 + -0x18);
      }
      else {
        puVar7 = &DAT_14011eb68;
      }
    }
    else {
      iVar6 = (int)param_1[0x13];
      puVar7 = &DAT_14011eb68;
    }
    *puVar7 = 0x5d;
    uVar1 = *(undefined4 *)(puVar7 + 4);
    uVar2 = *(undefined4 *)(puVar7 + 8);
    uVar3 = *(undefined4 *)(puVar7 + 0xc);
    if (iVar6 < *(int *)((longlong)param_1 + 0x9c)) {
      *(int *)(param_1 + 0x13) = iVar6 + 1;
      lVar9 = param_1[0x12];
      lVar11 = (longlong)iVar6;
      *(undefined4 *)(lVar9 + lVar11 * 0x18) = 0x5f;
      *(undefined4 *)(lVar9 + 4 + lVar11 * 0x18) = uVar1;
      *(undefined4 *)(lVar9 + 8 + lVar11 * 0x18) = uVar2;
      *(undefined4 *)(lVar9 + 0xc + lVar11 * 0x18) = uVar3;
      *(undefined8 *)(lVar9 + 0x10 + lVar11 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)param_1,0x5f,uVar1,uVar2,uVar3);
    }
  }
  else {
    sVar10 = *(short *)(param_2 + 0x38);
    iVar6 = (int)param_1[0x13];
    lVar9 = (longlong)iVar6;
    if (iVar6 < *(int *)((longlong)param_1 + 0x9c)) {
      *(int *)(param_1 + 0x13) = iVar6 + 1;
      lVar11 = param_1[0x12];
      *(undefined4 *)(lVar11 + lVar9 * 0x18) = 0x5d;
      *(int *)(lVar11 + 4 + lVar9 * 0x18) = param_3;
      *(int *)(lVar11 + 8 + lVar9 * 0x18) = (int)sVar10;
      *(undefined4 *)(lVar11 + 0xc + lVar9 * 0x18) = 0;
      *(undefined8 *)(lVar11 + 0x10 + lVar9 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)param_1,0x5d,param_3,(int)sVar10,0);
    }
    if (*(char *)(*param_1 + 99) == '\0') {
      lVar9 = param_1[0x12];
      lVar11 = param_1[0x13];
      *(undefined1 *)(lVar9 + -0x17 + (longlong)(int)lVar11 * 0x18) = 0xfa;
      *(longlong *)(lVar9 + -8 + (longlong)(int)lVar11 * 0x18) = param_2;
    }
  }
  return;
}

