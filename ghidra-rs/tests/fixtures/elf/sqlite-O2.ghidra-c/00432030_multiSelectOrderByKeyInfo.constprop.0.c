
long multiSelectOrderByKeyInfo_constprop_0(long *param_1,long param_2)

{
  int iVar1;
  int *piVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  undefined8 *puVar8;
  long lVar9;
  long lVar10;
  int iVar11;
  long *plVar12;
  long lVar13;
  
  lVar10 = *param_1;
  piVar2 = *(int **)(param_2 + 0x48);
  if (piVar2 == (int *)0x0) {
    lVar10 = sqlite3KeyInfoAlloc(lVar10,1,1);
    return lVar10;
  }
  iVar1 = *piVar2;
  lVar7 = sqlite3KeyInfoAlloc(lVar10,iVar1 + 1,1);
  if ((lVar7 != 0) && (0 < iVar1)) {
    lVar13 = 0;
    plVar12 = (long *)(piVar2 + 2);
    do {
      lVar9 = *plVar12;
      if ((*(byte *)(lVar9 + 5) & 1) == 0) {
        lVar3 = *(long *)(param_2 + 0x50);
        iVar11 = *(ushort *)((long)plVar12 + 0x14) - 1;
        if (((lVar3 == 0) ||
            (((lVar4 = *(long *)(lVar3 + 0x50), lVar4 == 0 ||
              (((lVar5 = *(long *)(lVar4 + 0x50), lVar5 == 0 ||
                (((lVar6 = *(long *)(lVar5 + 0x50), lVar6 == 0 ||
                  (((*(long *)(lVar6 + 0x50) == 0 ||
                    (puVar8 = (undefined8 *)multiSelectCollSeq(param_1), puVar8 == (undefined8 *)0x0
                    )) && ((**(int **)(lVar6 + 0x20) <= iVar11 ||
                           (puVar8 = (undefined8 *)
                                     sqlite3ExprCollSeq(param_1,*(undefined8 *)
                                                                 (*(int **)(lVar6 + 0x20) +
                                                                 (long)iVar11 * 6 + 2)),
                           puVar8 == (undefined8 *)0x0)))))) &&
                 ((**(int **)(lVar5 + 0x20) <= iVar11 ||
                  (puVar8 = (undefined8 *)
                            sqlite3ExprCollSeq(param_1,*(undefined8 *)
                                                        (*(int **)(lVar5 + 0x20) +
                                                        (long)iVar11 * 6 + 2)),
                  puVar8 == (undefined8 *)0x0)))))) &&
               ((**(int **)(lVar4 + 0x20) <= iVar11 ||
                (puVar8 = (undefined8 *)
                          sqlite3ExprCollSeq(param_1,*(undefined8 *)
                                                      (*(int **)(lVar4 + 0x20) +
                                                      (long)iVar11 * 6 + 2)),
                puVar8 == (undefined8 *)0x0)))))) &&
             ((**(int **)(lVar3 + 0x20) <= iVar11 ||
              (puVar8 = (undefined8 *)
                        sqlite3ExprCollSeq(param_1,*(undefined8 *)
                                                    (*(int **)(lVar3 + 0x20) + (long)iVar11 * 6 + 2)
                                          ), puVar8 == (undefined8 *)0x0)))))) &&
           ((**(int **)(param_2 + 0x20) <= iVar11 ||
            (puVar8 = (undefined8 *)
                      sqlite3ExprCollSeq(param_1,*(undefined8 *)
                                                  (*(int **)(param_2 + 0x20) + (long)iVar11 * 6 + 2)
                                        ), puVar8 == (undefined8 *)0x0)))) {
          puVar8 = *(undefined8 **)(lVar10 + 0x10);
        }
        lVar9 = sqlite3ExprAddCollateString(param_1,lVar9,*puVar8);
        *plVar12 = lVar9;
      }
      else {
        puVar8 = (undefined8 *)sqlite3ExprCollSeq(param_1,lVar9);
      }
      *(undefined8 **)(lVar7 + 0x20 + lVar13 * 8) = puVar8;
      *(char *)(*(long *)(lVar7 + 0x18) + lVar13) = (char)plVar12[2];
      lVar13 = lVar13 + 1;
      plVar12 = plVar12 + 3;
    } while (lVar13 != iVar1);
  }
  return lVar7;
}

