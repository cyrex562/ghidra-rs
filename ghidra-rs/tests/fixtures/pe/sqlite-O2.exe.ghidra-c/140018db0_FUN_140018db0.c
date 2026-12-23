
undefined8 FUN_140018db0(longlong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  if (*(code **)(param_1 + 0x150) != (code *)0x0) {
    (**(code **)(param_1 + 0x150))(*(undefined8 *)(param_1 + 0x148));
  }
  *(undefined8 *)(param_1 + 0x158) = param_2;
  *(undefined8 *)(param_1 + 0x148) = param_3;
  *(undefined8 *)(param_1 + 0x150) = param_4;
  return 0;
}

