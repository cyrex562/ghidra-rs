
void FUN_140098470(longlong param_1,longlong param_2)

{
  longlong *plVar1;
  longlong lVar2;
  undefined8 *puVar3;
  longlong lVar4;
  int iVar5;
  longlong lVar6;
  longlong *plVar7;
  undefined4 uVar8;
  int iVar9;
  
  if (0 < *(int *)(param_2 + 0x38)) {
    plVar1 = *(longlong **)(param_1 + 0x10);
    plVar7 = *(longlong **)(param_2 + 0x30);
    iVar9 = 0;
    do {
      uVar8 = 0;
      if (*(undefined4 **)(*plVar7 + 0x20) != (undefined4 *)0x0) {
        uVar8 = **(undefined4 **)(*plVar7 + 0x20);
      }
      lVar4 = plVar7[2];
      iVar5 = (int)plVar1[0x13];
      lVar6 = (longlong)iVar5;
      if (iVar5 < *(int *)((longlong)plVar1 + 0x9c)) {
        *(int *)(plVar1 + 0x13) = iVar5 + 1;
        lVar2 = plVar1[0x12];
        *(undefined4 *)(lVar2 + lVar6 * 0x18) = 0xa3;
        *(int *)(lVar2 + 4 + lVar6 * 0x18) = (int)lVar4;
        *(undefined4 *)(lVar2 + 8 + lVar6 * 0x18) = uVar8;
        *(undefined4 *)(lVar2 + 0xc + lVar6 * 0x18) = 0;
        *(undefined8 *)(lVar2 + 0x10 + lVar6 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar1,0xa3,(int)lVar4,uVar8,0);
      }
      puVar3 = (undefined8 *)plVar7[1];
      lVar4 = *plVar1;
      if (*(char *)(lVar4 + 99) == '\0') {
        lVar4 = plVar1[0x12];
        lVar6 = plVar1[0x13];
        *(undefined1 *)(lVar4 + -0x17 + (longlong)(int)lVar6 * 0x18) = 0xf8;
        *(undefined8 **)(lVar4 + -8 + (longlong)(int)lVar6 * 0x18) = puVar3;
      }
      else if ((*(byte *)((longlong)puVar3 + 4) & 0x10) != 0) {
        if (*(longlong *)(lVar4 + 0x300) == 0) {
          if (puVar3 < *(undefined8 **)(lVar4 + 0x1f0)) {
            if (puVar3 < *(undefined8 **)(lVar4 + 0x1e0)) {
              if (puVar3 < *(undefined8 **)(lVar4 + 0x1e8)) goto LAB_14009858f;
              *puVar3 = *(undefined8 *)(lVar4 + 0x1c8);
              *(undefined8 **)(lVar4 + 0x1c8) = puVar3;
            }
            else {
              *puVar3 = *(undefined8 *)(lVar4 + 0x1d8);
              *(undefined8 **)(lVar4 + 0x1d8) = puVar3;
            }
          }
          else {
LAB_14009858f:
            if (DAT_14011ca28 != 0) {
              iVar5 = (*DAT_14011ca60)(puVar3);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(puVar3);
          }
        }
        else {
          FUN_14001cf80(lVar4,(ulonglong)puVar3);
        }
      }
      iVar9 = iVar9 + 1;
      plVar7 = plVar7 + 4;
    } while (iVar9 < *(int *)(param_2 + 0x38));
  }
  return;
}

