
undefined8 FUN_140039680(longlong *param_1,undefined4 param_2,undefined8 *param_3)

{
  char cVar1;
  undefined8 uVar2;
  
  cVar1 = (**(code **)(*param_1 + 0x28))();
  uVar2 = 0xffffe672;
  if (cVar1 != '\0') {
    uVar2 = (**(code **)(*param_1 + 0x30))(param_1,param_2);
    *param_3 = uVar2;
    uVar2 = 0;
  }
  return uVar2;
}

