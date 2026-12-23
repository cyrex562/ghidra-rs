
/* DWARF original prototype: basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *
   _M_append(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this, char * __s,
   size_type __n) */

basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::_M_append
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this,char *__s,
          size_type __n)

{
  size_type sVar1;
  size_type sVar2;
  pointer pcVar3;
  size_type __n_local;
  char *__s_local;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  size_type __len;
  
  sVar1 = size(this);
  sVar2 = capacity(this);
  if (sVar2 < sVar1 + __n) {
    sVar2 = size(this);
    _M_mutate(this,sVar2,0,__s,__n);
  }
  else if (__n != 0) {
    pcVar3 = _M_data(this);
    sVar2 = size(this);
    _S_copy(pcVar3 + sVar2,__s,__n);
  }
  _M_set_length(this,sVar1 + __n);
  return this;
}

