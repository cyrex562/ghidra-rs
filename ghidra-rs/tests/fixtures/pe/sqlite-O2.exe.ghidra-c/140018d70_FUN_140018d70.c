
undefined8 FUN_140018d70(longlong param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  
  uVar1 = *(undefined8 *)(param_1 + 0x138);
  *(undefined8 *)(param_1 + 0x140) = param_2;
  *(undefined8 *)(param_1 + 0x138) = param_3;
  return uVar1;
}

