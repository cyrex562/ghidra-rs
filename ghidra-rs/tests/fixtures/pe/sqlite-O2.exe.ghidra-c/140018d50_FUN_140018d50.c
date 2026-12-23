
undefined8 FUN_140018d50(longlong param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  
  uVar1 = *(undefined8 *)(param_1 + 0x118);
  *(undefined8 *)(param_1 + 0x120) = param_2;
  *(undefined8 *)(param_1 + 0x118) = param_3;
  return uVar1;
}

