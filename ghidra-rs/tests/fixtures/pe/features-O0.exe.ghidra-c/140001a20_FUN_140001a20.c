
undefined8 FUN_140001a20(int param_1)

{
  undefined8 uVar1;
  
  if (param_1 - 9U < 0x6c || param_1 == 0x75) {
                    /* WARNING: Could not recover jumptable at 0x000140001a50. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar1 = (*(code *)(&DAT_14002b070 + *(int *)(&DAT_14002b070 + (ulonglong)(param_1 - 9U) * 4)))()
    ;
    return uVar1;
  }
  return 0;
}

