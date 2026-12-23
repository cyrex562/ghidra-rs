
_EXCEPTION_DISPOSITION __cdecl
__gxx_personality_seh0
          (_EXCEPTION_RECORD *param_1,void *param_2,_CONTEXT *param_3,_DISPATCHER_CONTEXT *param_4)

{
  _EXCEPTION_DISPOSITION _Var1;
  
  _Var1 = _GCC_specific_handler(param_1,param_2,param_3,param_4,__gxx_personality_imp);
  return _Var1;
}

