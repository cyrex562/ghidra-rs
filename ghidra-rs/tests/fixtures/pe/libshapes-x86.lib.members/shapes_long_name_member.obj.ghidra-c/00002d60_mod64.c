
/* mod64 */

void __cdecl mod64(undefined4 param_1,undefined4 param_2,int param_3,int param_4)

{
  if (param_3 != 0 || param_4 != 0) {
    ___umoddi3(param_1,param_2,param_3,param_4);
  }
  return;
}

