
ulonglong FUN_14004e8d0(longlong param_1)

{
  byte bVar1;
  ulonglong uVar2;
  
  bVar1 = *(byte *)((longlong)*(undefined8 **)(param_1 + 0x18) + 9) >> 6;
  if (bVar1 == 2) {
                    /* WARNING: Could not recover jumptable at 0x00014004e8ea. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar2 = (**(code **)**(undefined8 **)(param_1 + 0x18))();
    return uVar2;
  }
  return (ulonglong)(bVar1 == 0);
}

