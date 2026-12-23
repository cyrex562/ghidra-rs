
undefined8 _dispatch_offset(long param_1)

{
  undefined8 uVar1;
  
                    /* local function entry for global function dispatch_offset at
                       {@address 010118e0} */
  if ((param_1 - 10U & 0xffffffff) < 9) {
                    /* WARNING: Could not recover jumptable at 0x0101192c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar1 = (*(code *)((long)*(int *)(((param_1 - 10U) * 4 & 0x3fffffffc) + 0xff8228) + 0xff8228))()
    ;
    return uVar1;
  }
  return 0;
}

