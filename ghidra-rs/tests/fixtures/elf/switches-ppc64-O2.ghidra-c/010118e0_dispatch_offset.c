
undefined8 dispatch_offset(long param_1)

{
  undefined8 uVar1;
  
  if ((param_1 - 10U & 0xffffffff) < 9) {
                    /* WARNING: Could not recover jumptable at 0x01011924. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar1 = (*(code *)(&DAT_01000220 + *(int *)(&DAT_01000220 + ((param_1 - 10U) * 4 & 0x3fffffffc))
                      ))();
    return uVar1;
  }
  return 0;
}

