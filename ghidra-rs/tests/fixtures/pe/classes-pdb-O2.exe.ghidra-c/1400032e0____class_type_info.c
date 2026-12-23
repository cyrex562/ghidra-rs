
void __thiscall __cxxabiv1::__class_type_info::~__class_type_info(__class_type_info *this)

{
  std::type_info::~type_info((type_info *)this);
  operator_delete(this);
  return;
}

