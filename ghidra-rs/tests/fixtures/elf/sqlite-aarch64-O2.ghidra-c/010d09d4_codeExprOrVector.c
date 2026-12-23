
void codeExprOrVector(long param_1,char *param_2,int param_3,uint param_4)

{
  char cVar1;
  int iVar2;
  int iVar3;
  long lVar4;
  undefined1 uVar5;
  int iVar6;
  char *pcVar7;
  undefined4 *puVar8;
  undefined1 *puVar9;
  long *plVar10;
  ulong uVar11;
  
  if (param_2 != (char *)0x0) {
    cVar1 = *param_2;
    if (cVar1 == -0x51) {
      cVar1 = param_2[2];
    }
    pcVar7 = param_2;
    if (cVar1 != -0x50) {
      if (cVar1 != -0x77) goto LAB_010d0a30;
      pcVar7 = *(char **)(param_2 + 0x20);
    }
    if (1 < **(int **)(pcVar7 + 0x20)) {
      if (((byte)param_2[5] >> 3 & 1) == 0) {
        if (param_4 == 0) {
          return;
        }
        uVar11 = (ulong)param_4;
        plVar10 = (long *)(*(long *)(param_2 + 0x20) + 8);
        do {
          lVar4 = *plVar10;
          if ((*(long *)(param_1 + 0x10) != 0) &&
             (iVar3 = sqlite3ExprCodeTarget(param_1,lVar4,param_3), param_3 != iVar3)) {
            if ((lVar4 == 0) || ((*(byte *)(lVar4 + 6) >> 5 & 1) == 0)) {
              uVar5 = 0x4f;
            }
            else {
              uVar5 = 0x4e;
            }
            lVar4 = *(long *)(param_1 + 0x10);
            iVar6 = *(int *)(lVar4 + 0x98);
            if (iVar6 < *(int *)(lVar4 + 0x9c)) {
              puVar9 = (undefined1 *)(*(long *)(lVar4 + 0x90) + (long)iVar6 * 0x18);
              *(int *)(lVar4 + 0x98) = iVar6 + 1;
              *puVar9 = uVar5;
              *(undefined2 *)(puVar9 + 2) = 0;
              *(int *)(puVar9 + 4) = iVar3;
              *(int *)(puVar9 + 8) = param_3;
              *(undefined4 *)(puVar9 + 0xc) = 0;
              *(undefined8 *)(puVar9 + 0x10) = 0;
              puVar9[1] = 0;
            }
            else {
              growOp3();
            }
          }
          uVar11 = uVar11 - 1;
          param_3 = param_3 + 1;
          plVar10 = plVar10 + 3;
        } while (uVar11 != 0);
        return;
      }
      lVar4 = *(long *)(param_1 + 0x10);
      iVar2 = sqlite3CodeSubselect(param_1,param_2);
      iVar3 = *(int *)(lVar4 + 0x98);
      iVar6 = param_4 - 1;
      if (iVar3 < *(int *)(lVar4 + 0x9c)) {
        puVar8 = (undefined4 *)(*(long *)(lVar4 + 0x90) + (long)iVar3 * 0x18);
        *(int *)(lVar4 + 0x98) = iVar3 + 1;
        *puVar8 = 0x4e;
        puVar8[1] = iVar2;
        puVar8[2] = param_3;
        puVar8[3] = iVar6;
        *(undefined8 *)(puVar8 + 4) = 0;
        return;
      }
      uVar5 = 0x4e;
      goto LAB_010d0be4;
    }
  }
LAB_010d0a30:
  if ((*(long *)(param_1 + 0x10) != 0) &&
     (iVar2 = sqlite3ExprCodeTarget(param_1,param_2,param_3), iVar2 != param_3)) {
    if ((param_2 == (char *)0x0) || (((byte)param_2[6] >> 5 & 1) == 0)) {
      uVar5 = 0x4f;
    }
    else {
      uVar5 = 0x4e;
    }
    lVar4 = *(long *)(param_1 + 0x10);
    iVar3 = *(int *)(lVar4 + 0x98);
    if (*(int *)(lVar4 + 0x9c) <= iVar3) {
      iVar6 = 0;
LAB_010d0be4:
      growOp3(lVar4,uVar5,iVar2,param_3,iVar6);
      return;
    }
    puVar9 = (undefined1 *)(*(long *)(lVar4 + 0x90) + (long)iVar3 * 0x18);
    *(int *)(lVar4 + 0x98) = iVar3 + 1;
    *puVar9 = uVar5;
    *(undefined2 *)(puVar9 + 2) = 0;
    *(int *)(puVar9 + 4) = iVar2;
    *(int *)(puVar9 + 8) = param_3;
    *(undefined4 *)(puVar9 + 0xc) = 0;
    *(undefined8 *)(puVar9 + 0x10) = 0;
    puVar9[1] = 0;
  }
  return;
}

