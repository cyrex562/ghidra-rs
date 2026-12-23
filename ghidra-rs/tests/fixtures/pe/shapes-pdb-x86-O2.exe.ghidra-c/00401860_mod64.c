
ulong64 __cdecl mod64(ulong64 param_1,ulong64 param_2)

{
  if (param_2 != 0) {
    param_1 = __umoddi3(param_1,param_2);
  }
  return param_1;
}

