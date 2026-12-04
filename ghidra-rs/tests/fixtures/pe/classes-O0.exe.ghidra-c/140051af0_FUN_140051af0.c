
ulonglong FUN_140051af0(longlong param_1)

{
  byte bVar1;
  ulonglong uVar2;
  
  bVar1 = *(byte *)((longlong)*(undefined8 **)(param_1 + 0x10) + 9) >> 6;
  if (bVar1 == 2) {
                    /* WARNING: Could not recover jumptable at 0x000140051b0a. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar2 = (**(code **)**(undefined8 **)(param_1 + 0x10))();
    return uVar2;
  }
  return (ulonglong)(bVar1 == 0);
}

