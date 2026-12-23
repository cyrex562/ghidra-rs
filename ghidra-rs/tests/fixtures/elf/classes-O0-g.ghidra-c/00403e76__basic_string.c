
/* DWARF original prototype: void
   ~basic_string(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this) */

void __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::~basic_string
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this)

{
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  
  _M_dispose(this);
  _Alloc_hider::~_Alloc_hider(&this->_M_dataplus);
  return;
}

