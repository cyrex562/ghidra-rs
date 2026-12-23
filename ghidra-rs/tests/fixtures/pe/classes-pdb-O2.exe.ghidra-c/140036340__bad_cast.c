
void __thiscall std::bad_cast::~bad_cast(bad_cast *this)

{
  exception::~exception((exception *)this);
  operator_delete(this);
  return;
}

