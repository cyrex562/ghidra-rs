
size_t type_name_len(Shape *s)

{
  char *__s;
  size_t sVar1;
  Shape *s_local;
  
  __s = std::type_info::name((type_info *)s->_vptr_Shape[-1]);
  sVar1 = strlen(__s);
  return sVar1;
}

