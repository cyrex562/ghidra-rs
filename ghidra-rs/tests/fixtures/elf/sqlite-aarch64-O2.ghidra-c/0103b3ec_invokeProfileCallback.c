
void invokeProfileCallback(undefined8 *param_1,long param_2)

{
  int *piVar1;
  long local_30;
  double local_28;
  
  piVar1 = (int *)*param_1;
  if ((*piVar1 < 2) || (*(code **)(piVar1 + 0x22) == (code *)0x0)) {
    (**(code **)(piVar1 + 0x1e))(piVar1,&local_28);
    local_30 = (long)(local_28 * 86400000.0);
  }
  else {
    (**(code **)(piVar1 + 0x22))(piVar1,&local_30);
  }
  local_28 = (double)((local_30 - *(long *)(param_2 + 0xc0)) * 1000000);
  if ((code *)param_1[0x20] != (code *)0x0) {
    (*(code *)param_1[0x20])(param_1[0x21],*(undefined8 *)(param_2 + 0xf8));
  }
  if ((*(byte *)((long)param_1 + 0x6a) >> 1 & 1) != 0) {
    (*(code *)param_1[0x1e])(2,param_1[0x1f],param_2,&local_28);
  }
  *(undefined8 *)(param_2 + 0xc0) = 0;
  return;
}

