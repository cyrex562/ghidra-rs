
void FUN_140069320(longlong *param_1,longlong param_2,undefined8 *param_3)

{
  if (param_2 == 0) {
    if (param_3 != (undefined8 *)0x0) {
      FUN_140050200(*param_1,param_3,1);
      return;
    }
  }
  else {
    *(undefined8 **)(param_2 + 0x20) = param_3;
    *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x200800;
    if ((int)param_1[6] == 0) {
      FUN_1400bf660(param_2);
      if (*(int *)(*param_1 + 0x94) < *(int *)(param_2 + 0x28)) {
        FUN_1400117e0(param_1);
      }
    }
  }
  return;
}

