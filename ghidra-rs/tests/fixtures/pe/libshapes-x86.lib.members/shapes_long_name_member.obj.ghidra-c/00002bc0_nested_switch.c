
/* nested_switch */

undefined4 __cdecl nested_switch(uint param_1)

{
  undefined4 uVar1;
  
  if (param_1 < 6) {
                    /* WARNING: Could not emulate address calculation at 0x00002bce */
                    /* WARNING: Treating indirect jump as call */
    uVar1 = (**(code **)(param_1 * 4 + 0x98))();
    return uVar1;
  }
  return 0xffffffff;
}

