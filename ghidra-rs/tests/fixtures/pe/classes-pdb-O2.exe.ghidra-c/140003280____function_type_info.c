
void __thiscall __cxxabiv1::__function_type_info::~__function_type_info(__function_type_info *this)

{
  std::type_info::~type_info((type_info *)this);
  operator_delete(this);
  return;
}

