
undefined8 FUN_140018cb0(longlong param_1,longlong param_2,undefined8 param_3)

{
  undefined8 uVar1;
  
  uVar1 = *(undefined8 *)(param_1 + 0x100);
  *(char *)(param_1 + 0x6a) = (param_2 != 0) << 6;
  *(longlong *)(param_1 + 0xf8) = param_2;
  *(undefined8 *)(param_1 + 0x100) = param_3;
  return uVar1;
}

