
length_error * __thiscall std::length_error::length_error(length_error *this,char *param_1)

{
  logic_error::logic_error((logic_error *)this,param_1);
  *(undefined ***)this = &PTR__logic_error_140055838;
  return (length_error *)&PTR__logic_error_140055838;
}

