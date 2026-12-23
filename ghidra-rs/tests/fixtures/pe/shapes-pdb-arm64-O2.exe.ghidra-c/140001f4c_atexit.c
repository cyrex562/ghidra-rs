
int atexit(_func___cdecl_void *param_1)

{
  int iVar1;
  
                    /* WARNING: Could not recover jumptable at 0x000140024da0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  iVar1 = _crt_atexit((int)param_1);
  return iVar1;
}

