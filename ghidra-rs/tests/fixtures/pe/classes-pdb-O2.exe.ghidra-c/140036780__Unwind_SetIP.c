
void __cdecl _Unwind_SetIP(_Unwind_Context *param_1,ulong64 param_2)

{
  __unw_set_reg((unw_cursor_t *)param_1,-1,param_2);
  return;
}

