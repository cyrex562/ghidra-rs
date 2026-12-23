
void __thiscall std::bad_typeid::~bad_typeid(bad_typeid *this)

{
  exception::~exception((exception *)this);
  operator_delete(this);
  return;
}

