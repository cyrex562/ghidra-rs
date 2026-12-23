
undefined8 FUN_14000bf00(longlong param_1,undefined8 param_2)

{
  longlong lVar1;
  undefined8 uVar2;
  
  lVar1 = **(longlong **)(param_1 + 0x48);
  if (lVar1 != 0) {
    uVar2 = (**(code **)(lVar1 + 0x50))(*(longlong **)(param_1 + 0x48),0x15,param_2);
    if (((int)uVar2 != 0xc) && ((int)uVar2 != 0)) {
      return uVar2;
    }
  }
  if ((*(char *)(param_1 + 0xb) == '\0') && (*(char *)(param_1 + 0xe) != '\0')) {
                    /* WARNING: Could not recover jumptable at 0x00014000bf56. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar2 = (**(code **)(**(longlong **)(param_1 + 0x48) + 0x28))();
    return uVar2;
  }
  return 0;
}

