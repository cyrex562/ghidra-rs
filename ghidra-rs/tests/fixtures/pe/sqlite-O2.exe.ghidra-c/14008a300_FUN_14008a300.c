
undefined8 FUN_14008a300(longlong *param_1,longlong param_2)

{
  int iVar1;
  longlong lVar2;
  int *piVar3;
  longlong lVar4;
  longlong lVar5;
  undefined8 uVar6;
  longlong *plVar7;
  longlong lVar8;
  longlong lVar9;
  longlong *plVar10;
  
  lVar2 = *param_1;
  uVar6 = 2;
  if ((*(int *)(lVar2 + 0x30) == 0) && (uVar6 = 1, (*(ushort *)(param_2 + 6) & 0x420) == 0)) {
    piVar3 = *(int **)(param_2 + 0x20);
    if ((piVar3 != (int *)0x0) && (iVar1 = *piVar3, 0 < (longlong)iVar1)) {
      lVar8 = 0;
      do {
        if ((*(longlong *)(piVar3 + lVar8 * 8 + 4) != 0) &&
           ((*(byte *)(piVar3 + lVar8 * 8 + 7) & 3) == 0)) {
          for (plVar7 = *(longlong **)(lVar2 + 0x188); plVar7 != (longlong *)0x0;
              plVar7 = (longlong *)plVar7[3]) {
            if (*plVar7 == *(longlong *)(piVar3 + lVar8 * 8 + 4)) {
              *plVar7 = 0;
              break;
            }
          }
        }
        lVar8 = lVar8 + 1;
      } while (lVar8 != iVar1);
    }
    piVar3 = *(int **)(param_2 + 0x28);
    if ((piVar3 != (int *)0x0) && (0 < *piVar3)) {
      lVar8 = 0;
      do {
        plVar7 = *(longlong **)(lVar2 + 0x188);
        if (plVar7 != (longlong *)0x0) {
          do {
            if (*plVar7 == *(longlong *)(piVar3 + lVar8 * 0x1c + 6)) {
              *plVar7 = 0;
              break;
            }
            plVar7 = (longlong *)plVar7[3];
          } while (plVar7 != (longlong *)0x0);
        }
        if (*(longlong *)(piVar3 + lVar8 * 0x1c + 0x14) != 0) {
          FUN_14007c080((longlong)param_1,*(longlong *)(piVar3 + lVar8 * 0x1c + 0x14));
        }
        plVar7 = *(longlong **)(piVar3 + lVar8 * 0x1c + 0x16);
        if ((plVar7 != (longlong *)0x0) && (lVar5 = plVar7[1], 0 < (longlong)(int)lVar5)) {
          lVar4 = *plVar7;
          plVar7 = *(longlong **)(lVar2 + 0x188);
          lVar9 = 0;
          do {
            if (plVar7 != (longlong *)0x0) {
              plVar10 = plVar7;
              do {
                if (*plVar10 == *(longlong *)(lVar4 + lVar9 * 0x10)) {
                  *plVar10 = 0;
                  break;
                }
                plVar10 = (longlong *)plVar10[3];
              } while (plVar10 != (longlong *)0x0);
            }
            lVar9 = lVar9 + 1;
          } while (lVar9 != (int)lVar5);
        }
        lVar8 = lVar8 + 1;
      } while (lVar8 < *piVar3);
    }
    FUN_14008a4b0(param_1,param_2);
    uVar6 = 0;
  }
  return uVar6;
}

