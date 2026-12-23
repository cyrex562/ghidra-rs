
char * __cdecl __unw_regname(unw_cursor_t *param_1,int param_2)

{
  char *pcVar1;
  
                    /* WARNING: Could not recover jumptable at 0x000140036dcc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  pcVar1 = (char *)(**(code **)(param_1->data[0] + 0x70))();
  return pcVar1;
}

