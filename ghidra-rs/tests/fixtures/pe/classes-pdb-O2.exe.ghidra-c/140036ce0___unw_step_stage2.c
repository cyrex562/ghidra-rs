
int __cdecl __unw_step_stage2(unw_cursor_t *param_1)

{
  int iVar1;
  
                    /* WARNING: Could not recover jumptable at 0x000140036cee. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  iVar1 = (**(code **)(param_1->data[0] + 0x40))(param_1,1);
  return iVar1;
}

