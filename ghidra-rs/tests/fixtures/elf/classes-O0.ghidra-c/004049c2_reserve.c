
/* std::__cxx11::string::reserve(unsigned long) */

void __thiscall std::__cxx11::string::reserve(string *this,ulong param_1)

{
  long lVar1;
  char *pcVar2;
  ulong local_38;
  string *local_30;
  ulong local_28;
  char *local_20;
  
  local_38 = param_1;
  local_30 = this;
  local_28 = capacity(this);
  if (local_28 < local_38) {
    local_20 = (char *)_M_create(local_30,&local_38,local_28);
    lVar1 = length(local_30);
    pcVar2 = (char *)_M_data(local_30);
    _S_copy(local_20,pcVar2,lVar1 + 1);
    _M_dispose(local_30);
    _M_data(local_30,local_20);
    _M_capacity(local_30,local_38);
  }
  return;
}

