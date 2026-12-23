
void finalizeAggFunctions(long param_1,long param_2)

{
  int iVar1;
  long lVar2;
  undefined8 *puVar3;
  undefined4 uVar4;
  undefined8 uVar5;
  undefined4 *puVar6;
  long *plVar7;
  int iVar8;
  long *plVar9;
  
  if (0 < *(int *)(param_2 + 0x38)) {
    plVar7 = *(long **)(param_1 + 0x10);
    plVar9 = *(long **)(param_2 + 0x30);
    iVar8 = 0;
    do {
      if (*(undefined4 **)(*plVar9 + 0x20) == (undefined4 *)0x0) {
        uVar4 = 0;
      }
      else {
        uVar4 = **(undefined4 **)(*plVar9 + 0x20);
      }
      iVar1 = (int)plVar7[0x13];
      lVar2 = plVar9[2];
      if (iVar1 < *(int *)((long)plVar7 + 0x9c)) {
        puVar6 = (undefined4 *)(plVar7[0x12] + (long)iVar1 * 0x18);
        *(int *)(plVar7 + 0x13) = iVar1 + 1;
        *puVar6 = 0xa3;
        puVar6[1] = (int)lVar2;
        puVar6[2] = uVar4;
        puVar6[3] = 0;
        *(undefined8 *)(puVar6 + 4) = 0;
      }
      else {
        growOp3(plVar7,0xa3,(int)lVar2,uVar4,0);
      }
      lVar2 = *plVar7;
      puVar3 = (undefined8 *)plVar9[1];
      if (*(char *)(lVar2 + 99) == '\0') {
        lVar2 = plVar7[0x12] + (long)(int)plVar7[0x13] * 0x18;
        *(undefined1 *)(lVar2 + -0x17) = 0xf8;
        *(undefined8 **)(lVar2 + -8) = puVar3;
      }
      else if ((*(byte *)((long)puVar3 + 4) >> 4 & 1) != 0) {
        if (*(long *)(lVar2 + 0x2f8) == 0) {
          if (puVar3 < *(undefined8 **)(lVar2 + 0x1e8)) {
            if (puVar3 < *(undefined8 **)(lVar2 + 0x1d8)) {
              if (puVar3 < *(undefined8 **)(lVar2 + 0x1e0)) goto LAB_010c047c;
              uVar5 = *(undefined8 *)(lVar2 + 0x1c0);
              *(undefined8 **)(lVar2 + 0x1c0) = puVar3;
              *puVar3 = uVar5;
            }
            else {
              uVar5 = *(undefined8 *)(lVar2 + 0x1d0);
              *(undefined8 **)(lVar2 + 0x1d0) = puVar3;
              *puVar3 = uVar5;
            }
          }
          else {
LAB_010c047c:
            if (sqlite3Config != 0) {
              iVar1 = (*DAT_01118580)(puVar3);
              sqlite3Stat = sqlite3Stat - iVar1;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(puVar3);
          }
        }
        else {
          measureAllocationSize();
        }
      }
      iVar8 = iVar8 + 1;
      plVar9 = plVar9 + 4;
    } while (iVar8 < *(int *)(param_2 + 0x38));
  }
  return;
}

