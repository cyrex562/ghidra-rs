
void windowAggFinal_isra_0(long *param_1,long param_2,int param_3)

{
  long lVar1;
  int iVar2;
  undefined4 uVar3;
  undefined4 *puVar4;
  long lVar5;
  long lVar6;
  int iVar7;
  long lVar8;
  long *plVar9;
  undefined1 *puVar10;
  
  plVar9 = (long *)param_1[2];
  lVar8 = param_2;
  if (plVar9 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar9 = (long *)sqlite3VdbeCreate();
  }
  for (; lVar8 != 0; lVar8 = *(long *)(lVar8 + 0x40)) {
    if (((*(int *)(param_2 + 0x84) == 0) && ((*(byte *)(*(long *)(lVar8 + 0x50) + 5) & 0x10) != 0))
       && (*(char *)(lVar8 + 0x21) != 'Z')) {
      sqlite3VdbeAddOp3(plVar9,0x49,0,*(undefined4 *)(lVar8 + 0x60),0);
      sqlite3VdbeAddOp3(plVar9,0x22,*(undefined4 *)(lVar8 + 100),0,0);
      sqlite3VdbeAddOp3(plVar9,0x5c,*(undefined4 *)(lVar8 + 100),0);
      iVar2 = (int)plVar9[0x13];
      iVar7 = iVar2 + -2;
      if (iVar2 + -2 < 0) {
        iVar7 = iVar2 + -1;
      }
      puVar10 = &dummy_68;
      if (*(char *)(*plVar9 + 99) == '\0') {
        puVar10 = (undefined1 *)(plVar9[0x12] + (long)iVar7 * 0x18);
      }
      *(int *)(puVar10 + 8) = iVar2;
    }
    else if (*(int *)(lVar8 + 0x68) == 0) {
      puVar4 = *(undefined4 **)(*(long *)(lVar8 + 0x70) + 0x20);
      uVar3 = 0;
      if (puVar4 != (undefined4 *)0x0) {
        uVar3 = *puVar4;
      }
      if (param_3 == 0) {
        sqlite3VdbeAddOp3(plVar9,0xa2,*(undefined4 *)(lVar8 + 0x5c),uVar3,
                          *(undefined4 *)(lVar8 + 0x60));
        lVar5 = *(long *)(lVar8 + 0x50);
        if (*(char *)(*plVar9 + 99) == '\0') {
          lVar1 = (long)(int)plVar9[0x13] * 3 + -3;
          lVar6 = plVar9[0x12];
          *(undefined1 *)(lVar6 + 1 + lVar1 * 8) = 0xf8;
          *(long *)(lVar6 + 0x10 + lVar1 * 8) = lVar5;
        }
        else if ((*(byte *)(lVar5 + 4) & 0x10) != 0) {
          sqlite3DbFreeNN();
        }
      }
      else {
        sqlite3VdbeAddOp3(plVar9,0xa3,*(undefined4 *)(lVar8 + 0x5c),uVar3,0);
        lVar5 = *(long *)(lVar8 + 0x50);
        if (*(char *)(*plVar9 + 99) == '\0') {
          lVar1 = (long)(int)plVar9[0x13] * 3 + -3;
          lVar6 = plVar9[0x12];
          *(undefined1 *)(lVar6 + 1 + lVar1 * 8) = 0xf8;
          *(long *)(lVar6 + 0x10 + lVar1 * 8) = lVar5;
        }
        else if ((*(byte *)(lVar5 + 4) & 0x10) != 0) {
          sqlite3DbFreeNN();
        }
        sqlite3VdbeAddOp3(plVar9,0x4e,*(undefined4 *)(lVar8 + 0x5c),*(undefined4 *)(lVar8 + 0x60),0)
        ;
        sqlite3VdbeAddOp3(plVar9,0x49,0,*(undefined4 *)(lVar8 + 0x5c));
      }
    }
  }
  return;
}

