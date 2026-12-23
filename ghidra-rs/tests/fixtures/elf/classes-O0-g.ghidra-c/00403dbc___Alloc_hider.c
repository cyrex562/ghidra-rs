
/* DWARF original prototype: void ~_Alloc_hider(_Alloc_hider * this) */

void __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::_Alloc_hider::
~_Alloc_hider(_Alloc_hider *this)

{
  _Alloc_hider *this_local;
  
  __new_allocator<char>::~__new_allocator((__new_allocator<char> *)this);
  return;
}

