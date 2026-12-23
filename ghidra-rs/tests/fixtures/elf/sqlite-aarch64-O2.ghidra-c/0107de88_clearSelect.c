
void clearSelect(long param_1,undefined8 *param_2,int param_3)

{
  bool bVar1;
  int iVar2;
  undefined8 uVar3;
  long *plVar4;
  long lVar5;
  undefined8 *puVar6;
  int *piVar7;
  int *piVar8;
  long lVar9;
  
  if (param_2 != (undefined8 *)0x0) {
    bVar1 = param_3 == 0;
    do {
      puVar6 = (undefined8 *)param_2[10];
      if (param_2[4] != 0) {
        exprListDeleteNN(param_1);
      }
      sqlite3SrcListDelete(param_1,param_2[5]);
      if (param_2[6] != 0) {
        sqlite3ExprDeleteNN(param_1);
      }
      if (param_2[7] != 0) {
        exprListDeleteNN(param_1);
      }
      if (param_2[8] != 0) {
        sqlite3ExprDeleteNN(param_1);
      }
      if (param_2[9] != 0) {
        exprListDeleteNN(param_1);
      }
      if (param_2[0xc] != 0) {
        sqlite3ExprDeleteNN(param_1);
      }
      piVar7 = (int *)param_2[0xd];
      if (piVar7 != (int *)0x0) {
        if (0 < *piVar7) {
          lVar9 = 0;
          piVar8 = piVar7 + 4;
          do {
            cteClear(param_1,piVar8);
            lVar9 = lVar9 + 1;
            piVar8 = piVar8 + 0xc;
          } while (lVar9 < *piVar7);
        }
        if (param_1 == 0) {
LAB_0107dfd0:
          if (sqlite3Config != 0) {
            iVar2 = (*DAT_01118580)(piVar7);
            sqlite3Stat = sqlite3Stat - iVar2;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(piVar7);
        }
        else if (*(long *)(param_1 + 0x2f8) == 0) {
          if (*(int **)(param_1 + 0x1e8) <= piVar7) goto LAB_0107dfd0;
          if (piVar7 < *(int **)(param_1 + 0x1d8)) {
            if (piVar7 < *(int **)(param_1 + 0x1e0)) goto LAB_0107dfd0;
            uVar3 = *(undefined8 *)(param_1 + 0x1c0);
            *(int **)(param_1 + 0x1c0) = piVar7;
            *(undefined8 *)piVar7 = uVar3;
          }
          else {
            uVar3 = *(undefined8 *)(param_1 + 0x1d0);
            *(int **)(param_1 + 0x1d0) = piVar7;
            *(undefined8 *)piVar7 = uVar3;
          }
        }
        else {
          measureAllocationSize(param_1,piVar7);
        }
      }
      lVar9 = param_2[0xf];
      while (lVar9 != 0) {
        lVar9 = *(long *)(lVar9 + 0x40);
        sqlite3WindowDelete(param_1);
      }
      lVar9 = param_2[0xe];
      while (lVar9 != 0) {
        plVar4 = *(long **)(lVar9 + 0x38);
        if (plVar4 != (long *)0x0) {
          lVar5 = *(long *)(lVar9 + 0x40);
          *plVar4 = lVar5;
          if (lVar5 != 0) {
            *(long **)(lVar5 + 0x38) = plVar4;
          }
          *(undefined8 *)(lVar9 + 0x38) = 0;
          lVar9 = param_2[0xe];
        }
      }
      if (!bVar1) {
        if (param_1 == 0) {
LAB_0107e064:
          if (sqlite3Config != 0) {
            iVar2 = (*DAT_01118580)(param_2);
            sqlite3Stat = sqlite3Stat - iVar2;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(param_2);
        }
        else if (*(long *)(param_1 + 0x2f8) == 0) {
          if (*(undefined8 **)(param_1 + 0x1e8) <= param_2) goto LAB_0107e064;
          if (param_2 < *(undefined8 **)(param_1 + 0x1d8)) {
            if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0107e064;
            uVar3 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = param_2;
            *param_2 = uVar3;
          }
          else {
            uVar3 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = param_2;
            *param_2 = uVar3;
          }
        }
        else {
          measureAllocationSize(param_1,param_2);
        }
      }
      bVar1 = false;
      param_2 = puVar6;
    } while (puVar6 != (undefined8 *)0x0);
  }
  return;
}

