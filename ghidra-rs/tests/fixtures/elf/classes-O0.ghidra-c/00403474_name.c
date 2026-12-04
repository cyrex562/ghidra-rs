
/* std::type_info::name() const */

long __thiscall std::type_info::name(type_info *this)

{
  long lVar1;
  
  if (**(char **)(this + 8) == '*') {
    lVar1 = *(long *)(this + 8) + 1;
  }
  else {
    lVar1 = *(long *)(this + 8);
  }
  return lVar1;
}

