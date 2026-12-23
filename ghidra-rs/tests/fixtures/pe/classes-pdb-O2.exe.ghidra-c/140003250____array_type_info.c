
void __thiscall __cxxabiv1::__array_type_info::~__array_type_info(__array_type_info *this)

{
  std::type_info::~type_info((type_info *)this);
  operator_delete(this);
  return;
}

