
/* WARNING: Enum "<unnamed-tag_00001AF0>": Some values do not have unique names */

<unnamed_tag_00001AF0> __cdecl _Unwind_RaiseException(_Unwind_Exception *param_1)

{
  _Unwind_Exception *local_10;
  
  param_1->private_[4] = 0;
  param_1->private_[5] = 0;
  param_1->private_[2] = 0;
  param_1->private_[3] = 0;
  param_1->private_[0] = 0;
  param_1->private_[1] = 0;
  local_10 = param_1;
  RaiseException(0x20474343,0,1,(ULONG_PTR *)&local_10);
  return _URC_END_OF_STACK;
}

