
undefined8 FUN_140017dd0(longlong param_1,undefined8 param_2,undefined8 param_3)

{
  *(undefined8 *)(param_1 + 0x280) = param_2;
  *(undefined8 *)(param_1 + 0x288) = param_3;
  *(undefined4 *)(param_1 + 0x290) = 0;
  *(undefined4 *)(param_1 + 0x2e4) = 0;
  return 0;
}

