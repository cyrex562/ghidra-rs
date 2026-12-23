
/* DWARF original prototype: void
   _M_destroy(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this, size_type
   __size) */

void __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::_M_destroy
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this,size_type __size)

{
  pointer __p;
  __new_allocator<char> *this_00;
  size_type __size_local;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  
  __p = _M_data(this);
  this_00 = &_M_get_allocator(this)->super___new_allocator<char>;
  __new_allocator<char>::deallocate(this_00,__p,__size + 1);
  return;
}

