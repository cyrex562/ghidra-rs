
invalid_argument_conflict * __thiscall
std::invalid_argument::invalid_argument(invalid_argument *this,char *param_1)

{
  logic_error::logic_error((logic_error *)this,param_1);
  *(undefined ***)this = &PTR__logic_error_1400557e0;
  return (invalid_argument_conflict *)&PTR__logic_error_1400557e0;
}

