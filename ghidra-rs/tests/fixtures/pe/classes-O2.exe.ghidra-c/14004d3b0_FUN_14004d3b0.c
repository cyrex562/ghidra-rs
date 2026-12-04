
ulonglong FUN_14004d3b0(longlong param_1)

{
  byte bVar1;
  ulonglong uVar2;
  
  bVar1 = *(byte *)((longlong)*(longlong **)(param_1 + 0x10) + 10) & 3;
  if (bVar1 == 2) {
                    /* WARNING: Could not recover jumptable at 0x00014004d3ca. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar2 = (**(code **)(**(longlong **)(param_1 + 0x10) + 8))();
    return uVar2;
  }
  return (ulonglong)(bVar1 == 0);
}

