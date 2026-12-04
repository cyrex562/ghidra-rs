
/* std::__cxx11::string::string<std::allocator<char> >(char const*, std::allocator<char> const&) */

void __thiscall
std::__cxx11::string::string<std::allocator<char>>(string *this,char *param_1,allocator *param_2)

{
  char *pcVar1;
  long lVar2;
  
  pcVar1 = (char *)_M_local_data(this);
  _Alloc_hider::_Alloc_hider((_Alloc_hider *)this,pcVar1,param_2);
  if (param_1 == (char *)0x0) {
                    /* try { // try from 004045ff to 00404631 has its CatchHandler @ 00404634 */
    std::__throw_logic_error("basic_string: construction from null is not valid");
  }
  lVar2 = char_traits<char>::length(param_1);
  _M_construct<char_const*>(this,param_1,param_1 + lVar2);
  return;
}

