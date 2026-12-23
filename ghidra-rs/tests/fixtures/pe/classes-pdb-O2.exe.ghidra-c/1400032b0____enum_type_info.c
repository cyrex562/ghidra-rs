
void __thiscall __cxxabiv1::__enum_type_info::~__enum_type_info(__enum_type_info *this)

{
  std::type_info::~type_info((type_info *)this);
  operator_delete(this);
  return;
}

