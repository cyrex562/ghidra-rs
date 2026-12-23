
void __thiscall std::bad_array_new_length::~bad_array_new_length(bad_array_new_length *this)

{
  operator_delete(this);
  return;
}

