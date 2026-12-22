
void autoIncrementEnd(long *param_1)

{
  int iVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  byte bVar5;
  long lVar6;
  int iVar7;
  long *plVar8;
  int iVar9;
  
  plVar8 = (long *)param_1[0x13];
  if (plVar8 != (long *)0x0) {
    lVar2 = *param_1;
    lVar3 = param_1[2];
    do {
      lVar4 = plVar8[2];
      iVar1 = *(int *)((long)plVar8 + 0x14);
      lVar6 = *(long *)(lVar2 + 0x20);
      if (*(char *)((long)param_1 + 0x1f) == '\0') {
        iVar9 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar9;
      }
      else {
        bVar5 = *(char *)((long)param_1 + 0x1f) - 1;
        *(byte *)((long)param_1 + 0x1f) = bVar5;
        iVar9 = *(int *)((long)param_1 + (ulong)bVar5 * 4 + 200);
      }
      sqlite3VdbeAddOp3(lVar3,0x37,iVar1 + 2,*(int *)(lVar3 + 0x98) + 7,iVar1);
      sqlite3OpenTable(param_1,0,(int)plVar8[2],
                       *(undefined8 *)(*(long *)((long)(int)lVar4 * 0x20 + lVar6 + 0x18) + 0x68),
                       0x65);
      lVar6 = sqlite3VdbeAddOpList_constprop_0(lVar3,5,autoIncEnd_44);
      if (lVar6 == 0) {
        return;
      }
      iVar7 = iVar1 + 1;
      *(int *)(lVar6 + 0x3c) = iVar9;
      *(int *)(lVar6 + 4) = iVar7;
      *(int *)(lVar6 + 0x20) = iVar7;
      *(int *)(lVar6 + 0x54) = iVar7;
      *(int *)(lVar6 + 0x34) = iVar1 + -1;
      *(int *)(lVar6 + 0x50) = iVar9;
      *(undefined2 *)(lVar6 + 0x4a) = 8;
      if (iVar9 != 0) {
        bVar5 = *(byte *)((long)param_1 + 0x1f);
        if (bVar5 < 8) {
          *(byte *)((long)param_1 + 0x1f) = bVar5 + 1;
          *(int *)((long)param_1 + (ulong)bVar5 * 4 + 200) = iVar9;
        }
      }
      plVar8 = (long *)*plVar8;
    } while (plVar8 != (long *)0x0);
  }
  return;
}

