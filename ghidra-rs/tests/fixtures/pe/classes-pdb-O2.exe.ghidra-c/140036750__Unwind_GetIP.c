
ulong64 __cdecl _Unwind_GetIP(_Unwind_Context *param_1)

{
  ulong64 local_10;
  
  __unw_get_reg((unw_cursor_t *)param_1,-1,&local_10);
  return local_10;
}

