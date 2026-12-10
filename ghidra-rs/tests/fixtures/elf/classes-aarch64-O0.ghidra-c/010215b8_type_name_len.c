
/* type_name_len(geo::Shape const&) */

void type_name_len(Shape *param_1)

{
  char *__s;
  
  __s = (char *)std::type_info::name_abi_nie220108_(*(type_info **)(*(long *)param_1 + -8));
  strlen(__s);
  return;
}

