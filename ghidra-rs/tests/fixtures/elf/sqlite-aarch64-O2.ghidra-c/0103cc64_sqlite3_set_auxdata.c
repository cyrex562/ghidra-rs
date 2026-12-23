
void sqlite3_set_auxdata(long param_1,int param_2,undefined8 param_3,code *UNRECOVERED_JUMPTABLE)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  long lVar4;
  long *plVar5;
  
  plVar5 = *(long **)(param_1 + 0x18);
  piVar3 = (int *)plVar5[0x25];
  do {
    if (piVar3 == (int *)0x0) {
      if (*plVar5 == 0) {
        piVar3 = (int *)sqlite3Malloc(0x20);
      }
      else {
        piVar3 = (int *)sqlite3DbMallocRawNN(*plVar5,0x20);
      }
      if (piVar3 == (int *)0x0) {
        if (UNRECOVERED_JUMPTABLE != (code *)0x0) {
                    /* WARNING: Could not recover jumptable at 0x0103cd44. Too many branches */
                    /* WARNING: Treating indirect jump as call */
          (*UNRECOVERED_JUMPTABLE)(param_3);
          return;
        }
      }
      else {
        piVar3[2] = 0;
        piVar3[3] = 0;
        piVar3[0] = 0;
        piVar3[1] = 0;
        piVar3[6] = 0;
        piVar3[7] = 0;
        piVar3[4] = 0;
        piVar3[5] = 0;
        iVar1 = *(int *)(param_1 + 0x20);
        iVar2 = *(int *)(param_1 + 0x24);
        lVar4 = plVar5[0x25];
        plVar5[0x25] = (long)piVar3;
        *piVar3 = iVar1;
        piVar3[1] = param_2;
        *(long *)(piVar3 + 6) = lVar4;
        if (iVar2 == 0) {
          *(undefined4 *)(param_1 + 0x24) = 0xffffffff;
        }
LAB_0103cd54:
        *(undefined8 *)(piVar3 + 2) = param_3;
        *(code **)(piVar3 + 4) = UNRECOVERED_JUMPTABLE;
      }
      return;
    }
    if ((piVar3[1] == param_2) && ((param_2 < 0 || (*piVar3 == *(int *)(param_1 + 0x20))))) {
      if (*(code **)(piVar3 + 4) != (code *)0x0) {
        (**(code **)(piVar3 + 4))(*(undefined8 *)(piVar3 + 2));
      }
      goto LAB_0103cd54;
    }
    piVar3 = *(int **)(piVar3 + 6);
  } while( true );
}

