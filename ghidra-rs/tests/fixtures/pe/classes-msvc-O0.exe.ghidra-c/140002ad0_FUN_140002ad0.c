
longlong FUN_140002ad0(void *param_1,undefined8 param_2,size_t param_3,undefined8 param_4)

{
  void *_Dst;
  undefined8 local_res10;
  size_t local_res18;
  undefined8 local_res20;
  
  local_res10 = param_2;
  local_res18 = param_3;
  local_res20 = param_4;
  _Dst = (void *)FUN_140002a00(&local_res10);
  memcpy(_Dst,param_1,local_res18);
  return (longlong)_Dst + local_res18;
}

