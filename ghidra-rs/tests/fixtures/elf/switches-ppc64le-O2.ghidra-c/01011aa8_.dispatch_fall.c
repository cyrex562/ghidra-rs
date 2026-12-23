
void _dispatch_fall(uint param_1,undefined8 param_2)

{
                    /* local function entry for global function dispatch_fall at {@address 01011aa0}
                        */
  if (param_1 < 8) {
                    /* WARNING: Could not emulate address calculation at 0x01011ad0 */
                    /* WARNING: Treating indirect jump as call */
    (*(code *)((long)*(int *)((ulong)param_1 * 4 + 0xff824c) + 0xff824c))();
    return;
  }
  act9(param_2);
  return;
}

