
/* std::__cxx11::string::capacity() const */

ulong __thiscall std::__cxx11::string::capacity(string *this)

{
  char cVar1;
  ulong local_10;
  
  cVar1 = _M_is_local(this);
  if (cVar1 == '\0') {
    local_10 = *(ulong *)(this + 0x10);
  }
  else {
    local_10 = 0xf;
  }
  if (0xe < local_10) {
    max_size(this);
  }
  return local_10;
}

