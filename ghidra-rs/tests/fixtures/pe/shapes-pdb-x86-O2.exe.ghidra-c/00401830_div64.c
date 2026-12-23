
long64 __cdecl div64(long64 param_1,long64 param_2)

{
  long64 lVar1;
  
  if (param_2 == 0) {
    return 0;
  }
  lVar1 = __divdi3(param_1,param_2);
  return lVar1;
}

