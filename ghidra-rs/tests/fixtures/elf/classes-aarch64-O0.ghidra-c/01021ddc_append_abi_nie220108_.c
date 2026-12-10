
/* std::string::append[abi:nie220108](std::string const&) */

void __thiscall std::string::append_abi_nie220108_(string *this,string *param_1)

{
  value_type *__s;
  size_type __n;
  
  __s = (value_type *)data_abi_nie220108_(param_1);
  __n = size_abi_nie220108_(param_1);
  __1::basic_string<char,_std::__1::char_traits<char>,_std::__1::allocator<char>_>::append
            ((basic_string<char,_std::__1::char_traits<char>,_std::__1::allocator<char>_> *)this,__s
             ,__n);
  return;
}

