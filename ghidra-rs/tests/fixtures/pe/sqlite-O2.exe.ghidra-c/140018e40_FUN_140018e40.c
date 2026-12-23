
undefined8 FUN_140018e40(longlong param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  
  uVar1 = *(undefined8 *)(param_1 + 0x170);
  *(undefined8 *)(param_1 + 0x168) = param_2;
  *(undefined8 *)(param_1 + 0x170) = param_3;
  return uVar1;
}

