
/* DWARF original prototype: const_pointer
   _M_local_data(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this) */

const_pointer __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::_M_local_data
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this)

{
  pointer pcVar1;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  
  pcVar1 = __ptr_traits_ptr_to<char_const*,_char_const,_false>::pointer_to
                     ((this->field_2)._M_local_buf);
  return pcVar1;
}

