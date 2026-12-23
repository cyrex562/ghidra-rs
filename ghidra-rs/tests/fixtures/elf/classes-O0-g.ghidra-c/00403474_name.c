
/* DWARF original prototype: char * name(type_info * this) */

char * __thiscall std::type_info::name(type_info *this)

{
  char *pcVar1;
  type_info *this_local;
  
  if (**(char **)(this + 8) == '*') {
    pcVar1 = (char *)(*(long *)(this + 8) + 1);
  }
  else {
    pcVar1 = *(char **)(this + 8);
  }
  return pcVar1;
}

