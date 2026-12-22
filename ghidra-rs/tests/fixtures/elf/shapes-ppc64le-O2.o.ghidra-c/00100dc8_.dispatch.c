
long _dispatch(uint param_1,undefined8 param_2,undefined8 param_3)

{
  long unaff_r2;
  int iVar1;
  
                    /* local function entry for global function dispatch at {@address 00100dc0} */
  iVar1 = 0;
  if (param_1 < 3) {
    iVar1 = (**(code **)(unaff_r2 + (ulong)param_1 * 8 + 0x60))(param_2,param_3);
  }
  return (long)iVar1;
}

