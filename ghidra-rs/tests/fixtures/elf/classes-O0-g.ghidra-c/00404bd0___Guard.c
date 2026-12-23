
/* DWARF original prototype: void ~_Guard(_Guard * this) */

void __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::
_M_construct<char_const*>::_Guard::~_Guard(_Guard *this)

{
  _Guard *this_local;
  
  if (this->_M_guarded != (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *)0x0)
  {
    _M_dispose(this->_M_guarded);
  }
  return;
}

