
int __cdecl __unw_get_proc_info(unw_cursor_t *param_1,unw_proc_info_t *param_2)

{
  int iVar1;
  
  (**(code **)(param_1->data[0] + 0x48))();
  iVar1 = -0x1995;
  if (param_2->end_ip != 0) {
    iVar1 = 0;
  }
  return iVar1;
}

