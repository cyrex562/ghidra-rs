
undefined8 FUN_14000e3c0(longlong param_1,int param_2)

{
  int *piVar1;
  
  piVar1 = *(int **)(*(longlong *)(param_1 + 0x18) + 0x128);
  while( true ) {
    if (piVar1 == (int *)0x0) {
      return 0;
    }
    if ((piVar1[1] == param_2) && ((param_2 < 0 || (*piVar1 == *(int *)(param_1 + 0x20))))) break;
    piVar1 = *(int **)(piVar1 + 6);
  }
  return *(undefined8 *)(piVar1 + 2);
}

