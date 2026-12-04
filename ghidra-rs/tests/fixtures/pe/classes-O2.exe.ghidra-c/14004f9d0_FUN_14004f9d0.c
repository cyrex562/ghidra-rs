
DWORD FUN_14004f9d0(DWORD *param_1,PFLS_CALLBACK_FUNCTION param_2)

{
  DWORD DVar1;
  
  DVar1 = FlsAlloc(param_2);
  if (DVar1 == 0xffffffff) {
                    /* WARNING: Could not recover jumptable at 0x00014004f9fd. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    DVar1 = GetLastError();
    return DVar1;
  }
  *param_1 = DVar1;
  return 0;
}

