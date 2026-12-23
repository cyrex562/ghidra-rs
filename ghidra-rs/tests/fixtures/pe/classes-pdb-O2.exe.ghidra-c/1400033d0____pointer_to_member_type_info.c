
void __thiscall
__cxxabiv1::__pointer_to_member_type_info::~__pointer_to_member_type_info
          (__pointer_to_member_type_info *this)

{
  std::type_info::~type_info((type_info *)this);
  operator_delete(this);
  return;
}

