
undefined8 FUN_14001f270(longlong param_1,undefined8 param_2,longlong param_3)

{
  if (param_3 == 0) {
    FUN_14001f2a0(param_1);
  }
  else {
    *(int *)(param_1 + 0x3c) = *(int *)(param_1 + 0x3c) + -1;
  }
  return 0;
}

