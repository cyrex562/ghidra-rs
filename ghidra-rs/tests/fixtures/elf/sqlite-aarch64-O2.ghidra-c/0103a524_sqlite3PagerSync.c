
undefined8 sqlite3PagerSync(long param_1,undefined8 param_2)

{
  undefined8 uVar1;
  long lVar2;
  
  lVar2 = **(long **)(param_1 + 0x48);
  if ((lVar2 == 0) ||
     (uVar1 = (**(code **)(lVar2 + 0x50))(*(long **)(param_1 + 0x48),0x15,param_2),
     (int)uVar1 == 0xc || (int)uVar1 == 0)) {
    if ((*(char *)(param_1 + 0xb) == '\0') && (*(char *)(param_1 + 0xe) != '\0')) {
                    /* WARNING: Could not recover jumptable at 0x0103a590. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      uVar1 = (**(code **)(**(long **)(param_1 + 0x48) + 0x28))();
      return uVar1;
    }
    uVar1 = 0;
  }
  return uVar1;
}

