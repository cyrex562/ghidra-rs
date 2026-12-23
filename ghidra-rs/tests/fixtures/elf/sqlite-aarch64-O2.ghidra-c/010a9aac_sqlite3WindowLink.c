
void sqlite3WindowLink(long param_1,long param_2)

{
  int *piVar1;
  int iVar2;
  int *piVar3;
  int *piVar4;
  long *plVar5;
  long lVar6;
  
  if (param_1 != 0) {
    plVar5 = (long *)(param_1 + 0x70);
    if (*plVar5 == 0) {
      *(undefined8 *)(param_2 + 0x40) = 0;
    }
    else {
      iVar2 = sqlite3WindowCompare(0,*plVar5,param_2,0);
      if (iVar2 != 0) {
        piVar4 = *(int **)(param_2 + 0x10);
        piVar3 = *(int **)(*plVar5 + 0x10);
        if (piVar4 == (int *)0x0 && piVar3 == (int *)0x0) {
          return;
        }
        if (((piVar4 != (int *)0x0) && (piVar3 != (int *)0x0)) && (*piVar4 == *piVar3)) {
          if (*piVar4 < 1) {
            return;
          }
          lVar6 = 0;
          piVar1 = piVar4;
          while( true ) {
            if (((char)piVar1[6] != (char)piVar3[6]) ||
               (iVar2 = sqlite3ExprCompare(0,*(undefined8 *)(piVar1 + 2),*(undefined8 *)(piVar3 + 2)
                                           ,0xffffffff), iVar2 != 0)) break;
            lVar6 = lVar6 + 1;
            piVar3 = piVar3 + 6;
            piVar1 = piVar1 + 6;
            if (*piVar4 <= lVar6) {
              return;
            }
          }
        }
        *(uint *)(param_1 + 4) = *(uint *)(param_1 + 4) | 0x2000000;
        return;
      }
      lVar6 = *plVar5;
      *(long *)(param_2 + 0x40) = lVar6;
      if (lVar6 != 0) {
        *(long **)(lVar6 + 0x38) = (long *)(param_2 + 0x40);
      }
    }
    *plVar5 = param_2;
    *(long **)(param_2 + 0x38) = plVar5;
  }
  return;
}

