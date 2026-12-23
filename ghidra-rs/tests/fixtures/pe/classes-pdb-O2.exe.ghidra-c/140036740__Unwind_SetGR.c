
void __cdecl _Unwind_SetGR(_Unwind_Context *param_1,int param_2,ulong64 param_3)

{
  __unw_set_reg((unw_cursor_t *)param_1,param_2,param_3);
  return;
}

