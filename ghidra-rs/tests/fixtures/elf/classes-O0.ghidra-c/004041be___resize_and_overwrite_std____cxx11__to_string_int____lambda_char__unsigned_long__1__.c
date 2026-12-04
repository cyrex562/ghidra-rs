
/* void std::__cxx11::string::__resize_and_overwrite<std::__cxx11::to_string(int)::{lambda(char*,
   unsigned long)#1}>(unsigned long, std::__cxx11::to_string(int)::{lambda(char*, unsigned long)#1})
    */

void std::__cxx11::string::
     __resize_and_overwrite<std::__cxx11::to_string(int)::_lambda(char*,unsigned_long)_1_>
               (string *param_1,ulong param_2,undefined8 param_3,undefined4 param_4)

{
  long in_FS_OFFSET;
  undefined8 local_58;
  undefined4 local_50;
  ulong local_48;
  string *local_40;
  char *local_38;
  undefined8 local_30;
  _Terminator local_28 [8];
  undefined8 uStack_20;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_58 = param_3;
  local_50 = param_4;
  local_48 = param_2;
  local_40 = param_1;
  reserve(param_1,param_2);
  local_38 = (char *)_M_data(local_40);
  uStack_20 = 0;
  local_28 = (_Terminator  [8])local_40;
  local_30 = to_string(int)::{lambda(char*,unsigned_long)#1}::operator()
                       ((_lambda_char__unsigned_long__1_ *)&local_58,local_38,local_48);
  uStack_20 = local_30;
  __resize_and_overwrite<std::__cxx11::to_string(int)::{lambda(char*,unsigned_long)#1}>(unsigned_long,std::__cxx11::to_string(int)::{lambda(char*,unsigned_long)#1})
  ::_Terminator::~_Terminator(local_28);
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

