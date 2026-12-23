
undefined8 FUN_140018d90(longlong param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  
  uVar1 = *(undefined8 *)(param_1 + 0x128);
  *(undefined8 *)(param_1 + 0x130) = param_2;
  *(undefined8 *)(param_1 + 0x128) = param_3;
  return uVar1;
}

