
/* std::__cxx11::string::append(std::__cxx11::string const&) */

void __thiscall std::__cxx11::string::append(string *this,string *param_1)

{
  ulong uVar1;
  char *pcVar2;
  
  uVar1 = size(param_1);
  pcVar2 = (char *)_M_data(param_1);
  append(this,pcVar2,uVar1);
  return;
}

