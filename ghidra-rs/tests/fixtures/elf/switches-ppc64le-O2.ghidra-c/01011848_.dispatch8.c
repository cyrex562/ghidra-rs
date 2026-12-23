
undefined8 _dispatch8(uint param_1)

{
  undefined8 uVar1;
  
                    /* local function entry for global function dispatch8 at {@address 01011840} */
  if (param_1 < 8) {
                    /* WARNING: Could not emulate address calculation at 0x0101185c */
                    /* WARNING: Treating indirect jump as call */
    uVar1 = (*(code *)((long)*(int *)((ulong)param_1 * 4 + 0xff8208) + 0xff8208))();
    return uVar1;
  }
  return 0xffffffffffffffff;
}

