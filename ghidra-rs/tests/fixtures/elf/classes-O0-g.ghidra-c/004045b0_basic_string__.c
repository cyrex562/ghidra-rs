
/* DWARF original prototype: void
   basic_string<>(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this, char *
   __s, allocator<char> * __a) */

void __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::basic_string<>
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this,char *__s,
          allocator<char> *__a)

{
  pointer __dat;
  size_t sVar1;
  forward_iterator_tag in_stack_ffffffffffffffb8;
  allocator<char> *__a_local;
  char *__s_local;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  char *__end;
  
  __dat = _M_local_data(this);
  _Alloc_hider::_Alloc_hider(&this->_M_dataplus,__dat,__a);
  if (__s == (char *)0x0) {
                    /* try { // try from 004045ff to 00404631 has its CatchHandler @ 00404634 */
    std::__throw_logic_error("basic_string: construction from null is not valid");
  }
  sVar1 = char_traits<char>::length(__s);
  _M_construct<char_const*>(this,__s,__s + sVar1,in_stack_ffffffffffffffb8);
  return;
}

