
/* std::__cxx11::to_string(int) */

__cxx11 * __thiscall std::__cxx11::to_string(__cxx11 *this,int param_1)

{
  byte bVar1;
  uint uVar2;
  uint local_1c;
  undefined8 local_14;
  
  bVar1 = -(char)(param_1 >> 0x1f);
  if (bVar1 == 0) {
    local_1c = param_1;
  }
  else {
    local_1c = -param_1;
  }
  uVar2 = __detail::__to_chars_len<unsigned_int>(local_1c,10);
  string::string((string *)this);
  local_14 = CONCAT44(uVar2,(uint)bVar1);
  string::__resize_and_overwrite<std::__cxx11::to_string(int)::_lambda(char*,unsigned_long)_1_>
            (this,uVar2 + bVar1,local_14,local_1c);
  return this;
}

