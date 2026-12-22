
long _dispatch(uint param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  
                    /* local function entry for global function dispatch at {@address 01012be0} */
  iVar1 = 0;
  if (param_1 < 3) {
    iVar1 = (**(code **)((ulong)param_1 * 8 + 0x1020538))(param_2,param_3);
  }
  return (long)iVar1;
}

