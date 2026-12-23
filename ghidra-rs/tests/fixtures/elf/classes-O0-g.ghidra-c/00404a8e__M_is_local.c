
/* DWARF original prototype: bool
   _M_is_local(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this) */

bool __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::_M_is_local
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this)

{
  pointer pcVar1;
  const_pointer pcVar2;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  
  pcVar1 = _M_data(this);
  pcVar2 = _M_local_data(this);
  return pcVar1 == pcVar2;
}

