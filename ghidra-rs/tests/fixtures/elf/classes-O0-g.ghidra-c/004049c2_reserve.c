
/* DWARF original prototype: void
   reserve(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this, size_type
   __res) */

void __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::reserve
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this,size_type __res)

{
  size_type sVar1;
  pointer __s;
  size_type __res_local;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  size_type __capacity;
  pointer __tmp;
  
  __res_local = __res;
  this_local = this;
  __capacity = capacity(this);
  if (__capacity < __res_local) {
    __tmp = _M_create(this_local,&__res_local,__capacity);
    sVar1 = length(this_local);
    __s = _M_data(this_local);
    _S_copy(__tmp,__s,sVar1 + 1);
    _M_dispose(this_local);
    _M_data(this_local,__tmp);
    _M_capacity(this_local,__res_local);
  }
  return;
}

