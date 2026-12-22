
undefined8 fixSelectCb(long param_1,long param_2)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  int iVar4;
  int iVar5;
  int *piVar6;
  long lVar7;
  int *piVar8;
  int iVar9;
  
  puVar1 = *(undefined8 **)(param_1 + 0x28);
  uVar2 = *(undefined8 *)*puVar1;
  iVar4 = sqlite3FindDbName(uVar2,puVar1[9]);
  piVar6 = *(int **)(param_2 + 0x28);
  if (piVar6 != (int *)0x0) {
    if (0 < *piVar6) {
      piVar8 = piVar6 + 2;
      iVar9 = 0;
      do {
        if (*(char *)(puVar1 + 8) == '\0') {
          lVar7 = *(long *)(piVar8 + 2);
          if (lVar7 != 0) {
            iVar5 = sqlite3FindDbName(uVar2,lVar7);
            if (iVar5 != iVar4) {
              sqlite3ErrorMsg(*puVar1,"%s %T cannot reference objects in database %s",puVar1[10],
                              puVar1[0xb],lVar7);
              return 2;
            }
            sqlite3DbFreeNN(uVar2,lVar7);
            *(byte *)((long)piVar8 + 0x3e) = *(byte *)((long)piVar8 + 0x3e) | 1;
            piVar8[2] = 0;
            piVar8[3] = 0;
          }
          uVar3 = puVar1[7];
          *(byte *)((long)piVar8 + 0x3d) = *(byte *)((long)piVar8 + 0x3d) | 0x40;
          *(undefined8 *)piVar8 = uVar3;
        }
        if ((*(long *)(piVar8 + 0x12) != 0) && (iVar5 = walkExpr(puVar1 + 1), iVar5 != 0)) {
          return 2;
        }
        iVar9 = iVar9 + 1;
        piVar8 = piVar8 + 0x1c;
      } while (iVar9 < *piVar6);
    }
    piVar6 = *(int **)(param_2 + 0x68);
    if ((piVar6 != (int *)0x0) && (0 < *piVar6)) {
      iVar4 = 0;
      do {
        iVar9 = sqlite3WalkSelect(param_1,*(undefined8 *)(piVar6 + (long)iVar4 * 0xc + 8));
        if (iVar9 != 0) {
          return 2;
        }
        iVar4 = iVar4 + 1;
        piVar6 = *(int **)(param_2 + 0x68);
      } while (iVar4 < *piVar6);
    }
  }
  return 0;
}

