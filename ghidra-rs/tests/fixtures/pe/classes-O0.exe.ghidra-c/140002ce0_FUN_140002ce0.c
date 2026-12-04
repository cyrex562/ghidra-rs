
undefined8 FUN_140002ce0(int *param_1,int *param_2)

{
  ulonglong uVar1;
  bool local_19;
  
  uVar1 = 0;
  local_19 = false;
  if (*param_1 == *param_2) {
    local_19 = param_1[1] == param_2[1];
    uVar1 = (ulonglong)CONCAT31((int3)((uint)param_1[1] >> 8),local_19);
  }
  return CONCAT71((int7)(uVar1 >> 8),local_19);
}

