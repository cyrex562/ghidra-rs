
string * std::__cxx11::to_string(string *__return_storage_ptr__,int __val)

{
  type __op;
  byte bVar1;
  uint uVar2;
  int __val_local;
  string *__str;
  bool __neg;
  uint __uval;
  uint __len;
  uint local_14;
  
  bVar1 = -(char)(__val >> 0x1f);
  if (bVar1 == 0) {
    __uval = __val;
  }
  else {
    __uval = -__val;
  }
  uVar2 = __detail::__to_chars_len<unsigned_int>(__uval,10);
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::basic_string
            (__return_storage_ptr__);
  local_14 = CONCAT31(0,bVar1);
  __op.____len = uVar2;
  __op._0_4_ = local_14;
  __op.____uval = __uval;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::
  __resize_and_overwrite<std::__cxx11::to_string(int)::<lambda(char*,_std::size_t)>_>
            (__return_storage_ptr__,(ulong)(uVar2 + bVar1),__op);
  return __return_storage_ptr__;
}

