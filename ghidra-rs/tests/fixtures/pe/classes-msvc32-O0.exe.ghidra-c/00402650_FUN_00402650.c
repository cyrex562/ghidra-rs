
int __cdecl FUN_00402650(void *param_1,undefined4 param_2,size_t param_3)

{
  void *_Dst;
  
  _Dst = (void *)FUN_004025b0(&param_2);
  memcpy(_Dst,param_1,param_3);
  return (int)_Dst + param_3;
}

