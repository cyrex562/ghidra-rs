
undefined8 sqlite3_get_auxdata(long param_1,int param_2)

{
  int *piVar1;
  
  piVar1 = *(int **)(*(long *)(param_1 + 0x18) + 0x128);
  while( true ) {
    if (piVar1 == (int *)0x0) {
      return 0;
    }
    if ((piVar1[1] == param_2) && ((*piVar1 == *(int *)(param_1 + 0x20) || (param_2 < 0)))) break;
    piVar1 = *(int **)(piVar1 + 6);
  }
  return *(undefined8 *)(piVar1 + 2);
}

