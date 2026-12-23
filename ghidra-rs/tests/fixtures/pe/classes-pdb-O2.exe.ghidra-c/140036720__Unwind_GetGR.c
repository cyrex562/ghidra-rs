
ulong64 __cdecl _Unwind_GetGR(_Unwind_Context *param_1,int param_2)

{
  ulong64 local_10;
  
  __unw_get_reg((unw_cursor_t *)param_1,param_2,&local_10);
  return local_10;
}

