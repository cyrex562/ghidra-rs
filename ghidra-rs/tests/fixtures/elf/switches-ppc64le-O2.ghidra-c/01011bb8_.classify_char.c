
void _classify_char(long param_1)

{
                    /* local function entry for global function classify_char at {@address 01011bb0}
                        */
  if ((param_1 - 0x61U & 0xffffffff) < 0x15) {
                    /* WARNING: Could not recover jumptable at 0x01011bdc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*(code *)((long)*(int *)(((param_1 - 0x61U) * 4 & 0x3fffffffc) + 0xff826c) + 0xff826c))();
    return;
  }
  act9();
  return;
}

