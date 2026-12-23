
void FUN_14000e410(longlong param_1,int param_2,undefined8 param_3,undefined *UNRECOVERED_JUMPTABLE)

{
  longlong *plVar1;
  int *piVar2;
  
  plVar1 = *(longlong **)(param_1 + 0x18);
  piVar2 = (int *)plVar1[0x25];
  do {
    if (piVar2 == (int *)0x0) {
      if (*plVar1 == 0) {
        piVar2 = (int *)FUN_140002c10(0x20);
      }
      else {
        piVar2 = (int *)FUN_14001cfd0(*plVar1,0x20);
      }
      if (piVar2 == (int *)0x0) {
        if (UNRECOVERED_JUMPTABLE != (undefined *)0x0) {
                    /* WARNING: Could not recover jumptable at 0x00014000e4f9. Too many branches */
                    /* WARNING: Treating indirect jump as call */
          (*(code *)UNRECOVERED_JUMPTABLE)(param_3);
          return;
        }
      }
      else {
        piVar2[4] = 0;
        piVar2[5] = 0;
        piVar2[6] = 0;
        piVar2[7] = 0;
        piVar2[0] = 0;
        piVar2[1] = 0;
        piVar2[2] = 0;
        piVar2[3] = 0;
        *piVar2 = *(int *)(param_1 + 0x20);
        piVar2[1] = param_2;
        *(longlong *)(piVar2 + 6) = plVar1[0x25];
        plVar1[0x25] = (longlong)piVar2;
        if (*(int *)(param_1 + 0x24) == 0) {
          *(undefined4 *)(param_1 + 0x24) = 0xffffffff;
        }
LAB_14000e4d0:
        *(undefined8 *)(piVar2 + 2) = param_3;
        *(undefined **)(piVar2 + 4) = UNRECOVERED_JUMPTABLE;
      }
      return;
    }
    if ((piVar2[1] == param_2) && ((param_2 < 0 || (*piVar2 == *(int *)(param_1 + 0x20))))) {
      if (*(code **)(piVar2 + 4) != (code *)0x0) {
        (**(code **)(piVar2 + 4))(*(undefined8 *)(piVar2 + 2));
      }
      goto LAB_14000e4d0;
    }
    piVar2 = *(int **)(piVar2 + 6);
  } while( true );
}

