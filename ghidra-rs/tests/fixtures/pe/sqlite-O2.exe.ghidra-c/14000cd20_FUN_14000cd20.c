
void FUN_14000cd20(undefined8 *param_1,longlong param_2)

{
  int *piVar1;
  longlong local_28;
  double local_20;
  
  piVar1 = (int *)*param_1;
  if ((*piVar1 < 2) || (*(code **)(piVar1 + 0x22) == (code *)0x0)) {
    (**(code **)(piVar1 + 0x1e))(piVar1,&local_20);
    local_28 = (longlong)(local_20 * 86400000.0);
  }
  else {
    (**(code **)(piVar1 + 0x22))(piVar1,&local_28);
  }
  local_20 = (double)((local_28 - *(longlong *)(param_2 + 0xc0)) * 1000000);
  if ((code *)param_1[0x21] != (code *)0x0) {
    (*(code *)param_1[0x21])(param_1[0x22],*(undefined8 *)(param_2 + 0xf8));
  }
  if ((*(byte *)((longlong)param_1 + 0x6a) & 2) != 0) {
    (*(code *)param_1[0x1f])(2,param_1[0x20],param_2,&local_20);
  }
  *(undefined8 *)(param_2 + 0xc0) = 0;
  return;
}

