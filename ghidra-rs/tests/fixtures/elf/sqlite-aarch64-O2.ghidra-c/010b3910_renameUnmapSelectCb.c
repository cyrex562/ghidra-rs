
undefined8 renameUnmapSelectCb(long *param_1,long param_2)

{
  uint uVar1;
  undefined8 uVar2;
  long lVar3;
  ulong uVar4;
  uint *puVar5;
  long *plVar6;
  long *plVar7;
  long lVar8;
  int *piVar9;
  long lVar10;
  
  lVar8 = *param_1;
  if (*(int *)(lVar8 + 0x30) == 0) {
    if ((*(ushort *)(param_2 + 6) & 0x420) == 0) {
      puVar5 = *(uint **)(param_2 + 0x20);
      if ((puVar5 != (uint *)0x0) && (uVar1 = *puVar5, 0 < (int)uVar1)) {
        uVar4 = 0;
        do {
          if ((*(long *)(puVar5 + uVar4 * 6 + 4) != 0) &&
             ((*(byte *)((long)puVar5 + uVar4 * 0x18 + 0x19) & 3) == 0)) {
            for (plVar7 = *(long **)(lVar8 + 0x188); plVar7 != (long *)0x0;
                plVar7 = (long *)plVar7[3]) {
              if (*plVar7 == *(long *)(puVar5 + uVar4 * 6 + 4)) {
                *plVar7 = 0;
                break;
              }
            }
          }
          uVar4 = uVar4 + 1;
        } while (uVar4 != uVar1);
      }
      piVar9 = *(int **)(param_2 + 0x28);
      if ((piVar9 != (int *)0x0) && (0 < *piVar9)) {
        lVar10 = 0;
        do {
          plVar7 = *(long **)(lVar8 + 0x188);
          if (plVar7 != (long *)0x0) {
            do {
              if (*plVar7 == *(long *)(piVar9 + lVar10 * 0x1c + 6)) {
                *plVar7 = 0;
                lVar3 = *(long *)(piVar9 + lVar10 * 0x1c + 0x14);
                goto joined_r0x010b3a90;
              }
              plVar7 = (long *)plVar7[3];
            } while (plVar7 != (long *)0x0);
          }
          lVar3 = *(long *)(piVar9 + lVar10 * 0x1c + 0x14);
joined_r0x010b3a90:
          if (lVar3 != 0) {
            walkExpr(param_1);
          }
          plVar7 = *(long **)(piVar9 + lVar10 * 0x1c + 0x16);
          if ((plVar7 != (long *)0x0) && (uVar1 = *(uint *)(plVar7 + 1), 0 < (int)uVar1)) {
            lVar3 = *plVar7;
            plVar7 = *(long **)(lVar8 + 0x188);
            uVar4 = 0;
            do {
              if (plVar7 != (long *)0x0) {
                plVar6 = plVar7;
                do {
                  if (*plVar6 == *(long *)(lVar3 + uVar4 * 0x10)) {
                    *plVar6 = 0;
                    break;
                  }
                  plVar6 = (long *)plVar6[3];
                } while (plVar6 != (long *)0x0);
              }
              uVar4 = uVar4 + 1;
            } while (uVar4 != uVar1);
          }
          lVar10 = lVar10 + 1;
        } while (lVar10 < *piVar9);
      }
      renameWalkWith(param_1,param_2);
      uVar2 = 0;
    }
    else {
      uVar2 = 1;
    }
  }
  else {
    uVar2 = 2;
  }
  return uVar2;
}

