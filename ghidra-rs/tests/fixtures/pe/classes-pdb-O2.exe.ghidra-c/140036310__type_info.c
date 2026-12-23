
void __thiscall std::type_info::~type_info(type_info *this)

{
  operator_delete(this);
  return;
}

