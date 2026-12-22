
undefined4 renameUnmapSelectCb(long *param_1,long param_2)

{
  long lVar1;
  int *piVar2;
  long *plVar3;
  long *plVar4;
  long *plVar5;
  long *plVar6;
  int iVar7;
  long *plVar8;
  undefined4 uVar9;
  int iVar10;
  
  lVar1 = *param_1;
  if (*(int *)(lVar1 + 0x30) == 0) {
    if ((*(ushort *)(param_2 + 6) & 0x420) == 0) {
      piVar2 = *(int **)(param_2 + 0x20);
      if ((piVar2 != (int *)0x0) && (iVar10 = *piVar2, 0 < iVar10)) {
        plVar8 = (long *)(piVar2 + 4);
        iVar7 = 0;
LAB_00422c0c:
        do {
          if ((*plVar8 != 0) && ((*(byte *)((long)piVar2 + (long)iVar7 * 0x18 + 0x19) & 3) == 0)) {
            for (plVar4 = *(long **)(lVar1 + 0x188); plVar4 != (long *)0x0;
                plVar4 = (long *)plVar4[3]) {
              if (*plVar8 == *plVar4) {
                iVar7 = iVar7 + 1;
                *plVar4 = 0;
                plVar8 = plVar8 + 3;
                if (iVar7 == iVar10) goto LAB_00422c51;
                goto LAB_00422c0c;
              }
            }
          }
          iVar7 = iVar7 + 1;
          plVar8 = plVar8 + 3;
        } while (iVar7 != iVar10);
      }
LAB_00422c51:
      piVar2 = *(int **)(param_2 + 0x28);
      if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
        plVar8 = (long *)(piVar2 + 6);
        iVar10 = 0;
LAB_00422c80:
        do {
          plVar4 = *(long **)(lVar1 + 0x188);
          if (plVar4 != (long *)0x0) {
            do {
              if (*plVar8 == *plVar4) {
                *plVar4 = 0;
                break;
              }
              plVar4 = (long *)plVar4[3];
            } while (plVar4 != (long *)0x0);
          }
          if (plVar8[7] != 0) {
            walkExpr(param_1);
          }
          plVar4 = (long *)plVar8[8];
          if ((plVar4 == (long *)0x0) || ((int)plVar4[1] < 1)) {
LAB_00422d1e:
            iVar10 = iVar10 + 1;
            plVar8 = plVar8 + 0xe;
            if (*piVar2 <= iVar10) break;
            goto LAB_00422c80;
          }
          plVar6 = (long *)*plVar4;
          plVar3 = *(long **)(lVar1 + 0x188);
          plVar4 = plVar6 + (long)(int)plVar4[1] * 2;
          if (plVar3 == (long *)0x0) {
            do {
              if (plVar4 == plVar6 + 2) break;
              plVar6 = plVar6 + 4;
            } while (plVar4 != plVar6);
            goto LAB_00422d1e;
          }
LAB_00422cf0:
          do {
            plVar5 = plVar3;
            do {
              if (*plVar6 == *plVar5) {
                plVar6 = plVar6 + 2;
                *plVar5 = 0;
                if (plVar4 == plVar6) goto LAB_00422d1e;
                goto LAB_00422cf0;
              }
              plVar5 = (long *)plVar5[3];
            } while (plVar5 != (long *)0x0);
            plVar6 = plVar6 + 2;
          } while (plVar4 != plVar6);
          iVar10 = iVar10 + 1;
          plVar8 = plVar8 + 0xe;
        } while (iVar10 < *piVar2);
      }
      renameWalkWith_isra_0(param_1,*(undefined8 *)(param_2 + 0x68));
      uVar9 = 0;
    }
    else {
      uVar9 = 1;
    }
  }
  else {
    uVar9 = 2;
  }
  return uVar9;
}

