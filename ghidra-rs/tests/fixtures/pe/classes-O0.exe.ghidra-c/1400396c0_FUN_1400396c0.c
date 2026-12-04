
undefined8 FUN_1400396c0(longlong *param_1,undefined4 param_2,undefined4 param_3)

{
  char cVar1;
  undefined8 uVar2;
  
  cVar1 = (**(code **)(*param_1 + 0x28))();
  uVar2 = 0xffffe672;
  if (cVar1 != '\0') {
    (**(code **)(*param_1 + 0x38))(param_1,param_2,param_3);
    uVar2 = 0;
  }
  return uVar2;
}

