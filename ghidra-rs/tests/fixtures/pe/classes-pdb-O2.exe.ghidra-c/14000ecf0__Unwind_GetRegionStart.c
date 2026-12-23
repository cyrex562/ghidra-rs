
ulong64 __cdecl _Unwind_GetRegionStart(_Unwind_Context *param_1)

{
  return (ulonglong)**(uint **)(param_1 + 0x68) + *(longlong *)(param_1 + 0x60);
}

