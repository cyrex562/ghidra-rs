
undefined8 renameTableSelectCb(long *param_1,long param_2)

{
  long *plVar1;
  long lVar2;
  long *plVar3;
  long *plVar4;
  int *piVar5;
  int *piVar6;
  
  if ((*(ushort *)(param_2 + 6) & 0x420) != 0) {
    return 1;
  }
  piVar5 = *(int **)(param_2 + 0x28);
  if (piVar5 == (int *)0x0) {
    return 2;
  }
  if (0 < *piVar5) {
    plVar1 = (long *)param_1[5];
    lVar2 = plVar1[2];
    piVar6 = piVar5 + (long)*piVar5 * 0x1c;
LAB_00422af9:
    do {
      if ((*(long *)(piVar5 + 10) == lVar2) && (*(long *)(piVar5 + 6) != 0)) {
        plVar3 = *(long **)(*param_1 + 0x188);
        if (plVar3 != (long *)0x0) {
          plVar4 = (long *)(*param_1 + 0x188);
          do {
            if (*(long *)(piVar5 + 6) == *plVar3) {
              piVar5 = piVar5 + 0x1c;
              *plVar4 = plVar3[3];
              plVar3[3] = *plVar1;
              *(int *)(plVar1 + 1) = (int)plVar1[1] + 1;
              *plVar1 = (long)plVar3;
              if (piVar5 == piVar6) goto LAB_00422b51;
              goto LAB_00422af9;
            }
            plVar4 = plVar3 + 3;
            plVar3 = (long *)plVar3[3];
          } while (plVar3 != (long *)0x0);
        }
      }
      piVar5 = piVar5 + 0x1c;
    } while (piVar5 != piVar6);
  }
LAB_00422b51:
  renameWalkWith_isra_0(param_1,*(undefined8 *)(param_2 + 0x68));
  return 0;
}

