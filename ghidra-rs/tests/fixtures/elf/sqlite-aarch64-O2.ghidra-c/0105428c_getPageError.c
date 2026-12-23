
undefined4 getPageError(long param_1,undefined8 param_2,undefined8 *param_3)

{
  undefined4 uVar1;
  
  uVar1 = *(undefined4 *)(param_1 + 0x30);
  *param_3 = 0;
  return uVar1;
}

